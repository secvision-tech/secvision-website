const { getDb } = require('./db');
const { classifyEngagement } = require('./engagement');   // #592
// #618: indexes the dashboard, pipeline, search and matching rely on. createIndex is idempotent; run once per container.
var __idx618 = false;
function ensureIndexes618(db) {
  if (__idx618) return; __idx618 = true;
  try {
    var j = db.collection('jobs');
    [[{ datePosted: -1 }], [{ dateScanned: -1 }], [{ jobType: 1, datePosted: -1 }], [{ status: 1 }], [{ detectedCountry: 1 }], [{ company: 1 }], [{ jobId: 1 }], [{ fpKey: 1 }],
     [{ 'assignedTo.email': 1 }], [{ engagementModel: 1 }], [{ searchCountry: 1 }], [{ 'candidateProfiles.sourceId': 1 }]].forEach(function (ix) { j.createIndex(ix[0], { background: true }).catch(function () {}); });
    var c = db.collection('consultant_profiles');
    [[{ sourceId: 1 }], [{ managed: 1 }], [{ country: 1 }], [{ email: 1 }], [{ fetchedAt: -1 }], [{ name: 1 }]].forEach(function (ix) { c.createIndex(ix[0], { background: true }).catch(function () {}); });
    db.collection('stats_cache').createIndex({ key: 1 }, { unique: true }).catch(function () {});
    db.collection('consultant_docs').createIndex({ consultantId: 1, uploadedAt: -1 }).catch(function () {});
  } catch (e) {}
}

// JWT decode (base64url → JSON, no signature verification — token comes from MSAL via HTTPS)
function decodeJwt(token) {
  try {
    var parts = token.split('.');
    if (parts.length !== 3) return null;
    var payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    var decoded = Buffer.from(payload, 'base64').toString('utf-8');
    return JSON.parse(decoded);
  } catch (e) { return null; }
}

// Validate JWT claims
var TENANT_ID = process.env.ENTRA_TENANT_ID || '';
var CLIENT_ID = process.env.ENTRA_CLIENT_ID || '';
var BOOTSTRAP_ADMIN = (process.env.BOOTSTRAP_ADMIN_EMAIL || '').toLowerCase();

function validateToken(event) {
  var authHeader = (event.headers || {}).authorization || (event.headers || {}).Authorization || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  var token = authHeader.slice(7);
  var claims = decodeJwt(token);
  if (!claims) return null;
  // Validate issuer (Microsoft Entra ID)
  if (claims.iss && !claims.iss.includes(TENANT_ID)) return null;
  // Validate audience
  if (claims.aud && claims.aud !== CLIENT_ID) return null;
  // Validate expiration
  if (claims.exp && claims.exp < Math.floor(Date.now() / 1000)) return null;
  return {
    email: (claims.preferred_username || claims.email || claims.upn || '').toLowerCase(),
    name: claims.name || '',
    entraId: claims.oid || claims.sub || '',
    tenantId: claims.tid || ''
  };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS')
    return { statusCode: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'POST, OPTIONS' }, body: '' };
  if (event.httpMethod !== 'POST')
    return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
  var hdrs = { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'application/json' };

  try {
    var body = JSON.parse(event.body);
    var action = body.action;
    var db = await getDb();
    var col = db.collection('jobs');

    // Validate auth token (allow provisionUser without full user record)
    var authUser = validateToken(event);

    // ACTION: provisionUser — create/update user on login
    if (action === 'provisionUser') {
      if (!authUser || !authUser.email) return { statusCode: 401, headers: hdrs, body: JSON.stringify({ error: 'Invalid token' }) };
      var usersCol = db.collection('users');
      var existing = await usersCol.findOne({ email: authUser.email });
      if (existing) {
        // Update last login
        await usersCol.updateOne({ _id: existing._id }, { $set: { lastLogin: new Date(), name: authUser.name || existing.name } });
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ user: existing, isNew: false }) };
      }
      // New user — check if bootstrap admin
      var isBootstrap = authUser.email === BOOTSTRAP_ADMIN;
      var newUser = {
        email: authUser.email,
        name: body.name || authUser.name || '',
        entraId: authUser.entraId,
        userType: 'internal',
        externalCompany: null,
        department: '',
        groups: [],
        role: isBootstrap ? 'super_admin' : 'pending',
        status: isBootstrap ? 'active' : 'pending',
        preferences: {},
        invitedBy: null,
        lastLogin: new Date(),
        createdAt: new Date(),
        updatedAt: new Date()
      };
      var result = await usersCol.insertOne(newUser);
      newUser._id = result.insertedId;
      if (!isBootstrap) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ user: newUser, isNew: true, message: 'Account pending admin approval' }) };
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ user: newUser, isNew: true }) };
    }

    // ===== RBAC PERMISSION MATRIX =====
    var ACTION_PERMISSIONS = {
      // Data Maintenance: super_admin only
      reExtract: ['super_admin'], fixCountries: ['super_admin'], fixCompanyTypes: ['super_admin'],
      fixCompanyUrls: ['super_admin'], fixDescriptions: ['super_admin'], cleanNonCyber: ['super_admin'],
      // Settings: global = super_admin, user = all
      // User Management: admin+
      listUsers: ['super_admin', 'admin'], addUser: ['super_admin', 'admin'],
      updateUser: ['super_admin', 'admin'], deleteUser: ['super_admin', 'admin'],
      // Enrichment: manager+
      enrichCompany: ['super_admin', 'admin', 'manager'],
      getCompaniesNeedingEnrichment: ['super_admin', 'admin', 'manager'],
      updateCompanyIfEmpty: ['super_admin', 'admin', 'manager'],
      // Edit: analyst+
      updateField: ['super_admin', 'admin', 'manager', 'analyst'],
      updateStatus: ['super_admin', 'admin', 'manager', 'analyst'],
      // Read: all authenticated
      search: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      dashboard: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      getJob: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      getRecentContracts: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      classifyEngagementBackfill: ['super_admin', 'admin', 'manager'],   // #592
      recheckJobFacts: ['super_admin', 'admin', 'manager'],   // #694/#695
      classifyEngagementAI: ['super_admin', 'admin', 'manager', 'analyst'],   // #636
      getEnrichmentStatus: ['super_admin', 'admin', 'manager', 'analyst'],
      // Pie chart searches: all
      searchDashPie: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      searchContractByCountry: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      searchContractBySkill: ['super_admin', 'admin', 'manager', 'analyst', 'viewer'],
      // Contacts: analyst+ (not viewer)
      findContacts: ['super_admin', 'admin', 'manager', 'analyst'],
      saveContacts: ['super_admin', 'admin', 'manager', 'analyst'],
    };

    // Check RBAC for protected actions (skip for provisionUser and settings)
    if (action !== 'provisionUser' && action !== 'getSettings' && action !== 'saveSettings' && action !== 'updateUserPreferences') {
      var allowedRoles = ACTION_PERMISSIONS[action];
      if (allowedRoles && authUser) {
        var actionUser = await db.collection('users').findOne({ email: authUser.email });
        if (!actionUser || allowedRoles.indexOf(actionUser.role) === -1) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Access denied. Required role: ' + allowedRoles.join(' or ') }) };
        }
        if (actionUser.status !== 'active') {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Account is ' + actionUser.status + '. Contact your administrator.' }) };
        }
      }
    }

    // ===== PHASE 4: RBAC ENFORCEMENT =====
    // Get authenticated user's role from MongoDB
    var authRole = null;
    var authScope = { regions: [], countries: [] };
    if (authUser && authUser.email) {
      var emailRe = new RegExp('^' + authUser.email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i');
      var authUserDoc = await db.collection('users').findOne({ email: emailRe });
      if (authUserDoc) {
        authRole = authUserDoc.role;
        authScope.regions = Array.isArray(authUserDoc.allowedRegions) ? authUserDoc.allowedRegions : [];
        authScope.countries = Array.isArray(authUserDoc.allowedCountries) ? authUserDoc.allowedCountries : [];
      }
    }

    // #330 / region-as-countries: canonical region → countries map (mirrors frontend COUNTRIES)
    // Each entry: code (matches searchCountry) + full name (matches detectedCountry)
    var REGION_MAP = {
      'NA': [['us','United States'],['ca','Canada'],['mx','Mexico']],
      'EU': [['uk','United Kingdom'],['gb','United Kingdom'],['de','Germany'],['fr','France'],['nl','Netherlands'],['ie','Ireland'],['ch','Switzerland'],['se','Sweden'],['no','Norway'],['dk','Denmark'],['fi','Finland'],['be','Belgium'],['at','Austria'],['es','Spain'],['it','Italy'],['pl','Poland'],['pt','Portugal'],['cz','Czech Republic'],['ro','Romania']],
      'AP': [['in','India'],['au','Australia'],['sg','Singapore'],['jp','Japan'],['kr','South Korea'],['nz','New Zealand'],['hk','Hong Kong'],['my','Malaysia'],['ph','Philippines'],['id','Indonesia'],['th','Thailand']],
      'ME': [['ae','United Arab Emirates'],['sa','Saudi Arabia'],['il','Israel'],['qa','Qatar'],['bh','Bahrain'],['kw','Kuwait'],['om','Oman']],
      'AF': [['za','South Africa'],['ng','Nigeria'],['ke','Kenya'],['eg','Egypt'],['gh','Ghana'],['ma','Morocco']],
      'SA': [['br','Brazil'],['ar','Argentina'],['cl','Chile'],['co','Colombia'],['pe','Peru']]
    };
    // Map a country code (e.g. 'us') to its full detectedCountry name
    var CODE_TO_NAME = {};
    Object.keys(REGION_MAP).forEach(function(rk){ REGION_MAP[rk].forEach(function(p){ CODE_TO_NAME[p[0]] = p[1]; }); });

    // #330: Build a Mongo filter that restricts to the user's allowed regions/countries.
    // Regions are EXPANDED into their countries and matched on detectedCountry/searchCountry
    // (NOT searchRegion — that just records which search found the job and can be wrong for
    //  remote/mislabeled jobs). Empty scope = All. Super admin = everything.
    function scopeFilter() {
      if (authRole === 'super_admin') return null;
      var hasRegions = authScope.regions && authScope.regions.length > 0;
      var hasCountries = authScope.countries && authScope.countries.length > 0;
      if (!hasRegions && !hasCountries) return null; // All

      var codes = {};   // searchCountry codes (lowercase)
      var names = {};   // detectedCountry full names
      // Expand regions into their countries
      if (hasRegions) {
        authScope.regions.forEach(function(rg){
          (REGION_MAP[rg] || []).forEach(function(p){ codes[p[0]] = 1; names[p[1]] = 1; });
        });
      }
      // Add explicitly-assigned countries (stored as codes from the UI)
      if (hasCountries) {
        authScope.countries.forEach(function(c){
          var code = String(c).toLowerCase();
          codes[code] = 1;
          if (CODE_TO_NAME[code]) names[CODE_TO_NAME[code]] = 1;
        });
      }
      var codeList = Object.keys(codes);
      var nameList = Object.keys(names);
      if (!nameList.length && !codeList.length) return null;
      // Scope on detectedCountry (the ACTUAL job location). searchCountry only records which
      // search found the job and is unreliable (e.g. a Canada search can return an Australia job),
      // so it must NOT widen the scope. Match detectedCountry by full name; also accept jobs whose
      // detectedCountry is missing but searchCountry matches (best-effort for un-detected ones).
      var ors = [];
      if (nameList.length) ors.push({ detectedCountry: { $in: nameList } });
      if (codeList.length) ors.push({ $and: [ { searchCountry: { $in: codeList } }, { $or: [ { detectedCountry: { $in: [null, '', 'Unknown'] } }, { detectedCountry: { $exists: false } } ] } ] });
      return ors.length ? { $or: ors } : null;
    }
    // Merge scope into an existing filter object
    function applyScope(filter) {
      var sf = scopeFilter();
      if (!sf) return filter;
      if (!filter || Object.keys(filter).length === 0) return sf;
      return { $and: [filter, sf] };
    }


    // RBAC helper
    function requireRole(allowedRoles) {
      if (!authUser || !authRole) return { statusCode: 401, headers: hdrs, body: JSON.stringify({ error: 'Authentication required' }) };
      if (authRole === 'pending') return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Account pending approval' }) };
      if (allowedRoles.indexOf(authRole) === -1) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Insufficient permissions. Required: ' + allowedRoles.join(' or ') }) };
      return null;
    }
    var ALL_ACTIVE = ['super_admin', 'admin', 'manager', 'analyst', 'viewer'];
    var WRITE_ROLES = ['super_admin', 'admin', 'manager', 'analyst'];
    var MANAGER_UP = ['super_admin', 'admin', 'manager'];
    var ADMIN_UP = ['super_admin', 'admin'];
    var SUPER_ONLY = ['super_admin'];
    var STATUS_ROLES = ['super_admin', 'admin', 'manager', 'analyst']; // status: all except viewer
    var CONTACT_ADD_ROLES = ['super_admin', 'admin', 'manager', 'analyst']; // add/discover contacts
    var CONTACT_DEL_ROLES = ['super_admin', 'admin', 'manager']; // delete contacts: manager+

    // Define RBAC rules per action
    var ACTION_ROLES = {
      'search': ALL_ACTIVE, 'getDashboard': ALL_ACTIVE, 'getJob': ALL_ACTIVE, 'deleteJob': ['super_admin', 'admin', 'manager'],
      'getRecentContracts': ALL_ACTIVE, 'searchDashPie': ALL_ACTIVE, 'classifyEngagementBackfill': ['super_admin', 'admin', 'manager'], 'recheckJobFacts': ['super_admin', 'admin', 'manager'], 'classifyEngagementAI': ['super_admin', 'admin', 'manager', 'analyst'],   // #592 / #636
      'searchContractByCountry': ALL_ACTIVE, 'searchContractBySkill': ALL_ACTIVE,
      // #336: company/job field edits are manager+ ; status is analyst+
      'updateField': MANAGER_UP, 'updateJob': MANAGER_UP, 'updateCompanyInfo': MANAGER_UP, 'updateCompanyName': MANAGER_UP,   // #613
      'updateCompanyIfEmpty': MANAGER_UP, 'updateStatus': STATUS_ROLES,
      // contacts: add (analyst+), delete (manager+)
      'saveContacts': CONTACT_ADD_ROLES, 'addContact': CONTACT_ADD_ROLES, 'deleteContact': CONTACT_DEL_ROLES,
      'getEnrichmentStatus': MANAGER_UP, 'getCompaniesNeedingEnrichment': ADMIN_UP, 'propagateCompanyData': SUPER_ONLY, 'clearContaminatedSize': SUPER_ONLY, 'getCompaniesBySize': ADMIN_UP, 'getTopCompaniesNeedingSize': ADMIN_UP,
      'backupJobs': SUPER_ONLY, 'listBackups': ADMIN_UP, 'restoreJobs': SUPER_ONLY,
      'fixCountries': SUPER_ONLY, 'fixCompanyTypes': SUPER_ONLY,
      'fixCompanyUrls': SUPER_ONLY, 'reExtract': SUPER_ONLY,
      'fixDescriptions': SUPER_ONLY, 'cleanupNonCyber': SUPER_ONLY, 'fixExcessContacts': SUPER_ONLY,
      'getOrphanedContacts': ADMIN_UP, 'bulkUpdateContactCompanies': ADMIN_UP, 'fixOrphanedByEmail': SUPER_ONLY, 'fixContaminatedUrls': SUPER_ONLY, 'getContactsForLinkedinScrape': ADMIN_UP, 'tagScrapeFailed': ADMIN_UP, 'deleteCompanyContacts': CONTACT_DEL_ROLES,
      'listUsers': ADMIN_UP, 'addUser': ADMIN_UP,
      // #436: job assignment (manager+) and comments (any active role)
      'assignJob': MANAGER_UP, 'unassignJob': MANAGER_UP, 'listAssignees': MANAGER_UP,
      'myWork': ALL_ACTIVE, 'setNextAction': ['super_admin', 'admin', 'manager', 'analyst'],   // #604
      'addJobComment': ALL_ACTIVE, 'getJobActivity': ALL_ACTIVE,
      'getOutreach': ALL_ACTIVE, 'outreachBoard': ALL_ACTIVE, 'logOutreach': CONTACT_ADD_ROLES, 'updateOutreach': CONTACT_ADD_ROLES,   // #700
      'updateUser': ADMIN_UP, 'deleteUser': ADMIN_UP,
      'saveSettings': null, 'getSettings': ALL_ACTIVE,
      'updateUserPreferences': ALL_ACTIVE,
      'provisionUser': null // handled separately above
    };

    // Enforce RBAC (skip if no auth header — migration grace period)
    if (authUser && ACTION_ROLES[action] !== undefined && ACTION_ROLES[action] !== null) {
      var roleCheck = requireRole(ACTION_ROLES[action]);
      if (roleCheck) return roleCheck;
    }

    // ACTION: search - query saved jobs from database
    if (action === 'search') {
      var filter = {};
      if (body.query) {
        var q = body.query.trim();
        // #631: "SOC OR Splunk OR SIEM" → alternation (the box is already a case-insensitive regex, so "SOC|Splunk" also works)
        q = q.replace(/\s+OR\s+/gi, '|');
        // #444: a 24-hex query is an ID lookup — find that exact job.
        if (/^[0-9a-f]{24}$/i.test(q)) {
          try { filter._id = new (require('mongodb').ObjectId)(q); } catch (e) {}
        }
        // #352: Search targeted fields. Description is excluded from the general OR because
        // incidental mentions (e.g. "Google Cloud" matching a "Google" search) create noise.
        if (!filter._id) filter.$or = [
          { title: { $regex: q, $options: 'i' } },
          { titleClean: { $regex: q, $options: 'i' } },
          { company: { $regex: q, $options: 'i' } },
          { skills: { $regex: q, $options: 'i' } },
          { tools: { $regex: q, $options: 'i' } },
          { certifications: { $regex: q, $options: 'i' } },
          { compliance: { $regex: q, $options: 'i' } }
        ];
      }
      if (body.status && body.status !== 'all') filter.status = body.status;
      if (body.company) {
        var compSearch = body.company.replace(/[®™©]/g, '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        // #328: exactCompany flag for dashboard drill-down (clicking a company name) → exact match
        if (body.exactCompany) {
          filter.company = { $regex: '^' + compSearch + '$', $options: 'i' };
        } else {
          filter.company = { $regex: compSearch, $options: 'i' };
        }
      }
      if (body.companyType && body.companyType !== 'all') filter.companyType = body.companyType;
      if (body.jobType && body.jobType !== 'all') filter.jobType = body.jobType;
      if (body.c2cOnly) filter.engagementModel = { $in: ['C2C', 'C2C-likely'] };   // #592: 'C2C only' checkbox
      // #628: offshore filter — 'possible' hides jobs the classifier marked US-only (yes + unknown pass)
      if (body.offshore === 'possible') filter.offshoreOk = { $ne: 'no' };
      else if (body.offshore === 'yes') filter.offshoreOk = 'yes';
      else if (body.offshore === 'no') filter.offshoreOk = 'no';
      // #678: automation filter — jobs the daily run queued, or skipped (with reason)
      if (body.auto === 'queued') filter['autoQueue.status'] = 'queued';
      else if (body.auto === 'skipped') filter.autoSkipReason = { $exists: true, $nin: [null, ''] };
      else if (body.auto === 'run' && body.runId) filter.$and = (filter.$and || []).concat([{ $or: [{ autoRunId: String(body.runId) }, { 'autoQueue.runId': String(body.runId) }, { autoSkipRunId: String(body.runId) }] }]);   // #679/#680: all jobs harvested or touched by one run
      if (body.country && body.country !== 'all') filter.searchCountry = body.country;
      if (body.detectedCountry && body.detectedCountry !== 'all') filter.detectedCountry = body.detectedCountry;
      if (body.location) {
        if (body.exactLocation) {
          var locEsc = body.location.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          filter.location = { $regex: '^' + locEsc + '$', $options: 'i' };
        } else {
          filter.location = { $regex: body.location.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' };
        }
      }
      if (body.dateFrom || body.dateTo) {
        // #679: jobs that arrive without a posted date fall back to the date they were scanned, so a time period
        // never hides a job just because the board gave no date.
        var dr = {};
        if (body.dateFrom) dr.$gte = new Date(body.dateFrom);
        if (body.dateTo) dr.$lte = new Date(body.dateTo + 'T23:59:59Z');
        filter.$and = (filter.$and || []).concat([{ $or: [{ datePosted: dr }, { datePosted: { $in: [null, ''] }, dateScanned: dr }, { datePosted: { $exists: false }, dateScanned: dr }] }]);
      }

      var page = body.page || 1;
      var limit = body.limit || 100;
      var skip = (page - 1) * limit;
      var sort = body.sort ? (typeof body.sort === 'string' ? JSON.parse(body.sort) : body.sort) : { dateScanned: -1 };
      // Add _id as a deterministic tiebreaker so skip/limit block pagination is stable (no dupes/gaps)
      if (!sort._id) sort._id = -1;

      filter = applyScope(filter); // #330 region/country scoping
      var total = await col.countDocuments(filter);
      var jobs = await col.find(filter)
        .project({ description: 0 }) // exclude large field for list view
        .sort(sort)
        .skip(skip)
        .limit(limit)
        .toArray();

      // #387: expose how many matched consultants are saved against each job (light payload)
      var marginRole = (authRole === 'admin' || authRole === 'super_admin');   // #675
      jobs.forEach(function (j) {
        j.candidateCount = Array.isArray(j.candidateProfiles) ? j.candidateProfiles.length : 0;
        delete j.candidateProfiles;
        if (!marginRole) delete j.margin;   // #675: margin is admin / super-admin only
      });

      // Hybrid sort: only for the first block / non-paginated requests. For block pagination
      // (page > 1), rely on the deterministic DB sort so blocks don't overlap or reorder.
      if (page <= 1) {
        jobs.sort(function(a, b) {
          var aDate = a.datePosted ? new Date(a.datePosted).getTime() : 0;
          var bDate = b.datePosted ? new Date(b.datePosted).getTime() : 0;
          if (aDate && bDate) return bDate - aDate;
          if (aDate && !bDate) return -1;
          if (!aDate && bDate) return 1;
          var aScan = a.dateScanned ? new Date(a.dateScanned).getTime() : 0;
          var bScan = b.dateScanned ? new Date(b.dateScanned).getTime() : 0;
          return bScan - aScan;
        });
      }

      // Map _id to string and add idx
      jobs = jobs.map(function(j, i) {
        j._id = j._id.toString();
        j.idx = skip + i + 1;
        return j;
      });

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ jobs, total, page, pages: Math.ceil(total / limit) }) };
    }

    // ACTION: get - get single job with full description
    if (action === 'deleteJob') {
      // #560: permanent job deletion (role-gated), removes the job document only —
      // consultants referenced as candidates remain untouched in their own collection.
      var { ObjectId: DOID } = require('mongodb');
      var dq = null;
      if (body.id && /^[0-9a-f]{24}$/i.test(String(body.id))) dq = { _id: new DOID(String(body.id)) };
      else if (body.jobId) dq = { jobId: String(body.jobId) };
      if (!dq) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Provide id or jobId' }) };
      var ddoc = await col.findOne(dq, { projection: { title: 1, company: 1 } });
      if (!ddoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      await col.deleteOne({ _id: ddoc._id });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ deleted: true, title: ddoc.title || '', company: ddoc.company || '' }) };
    }
    if (action === 'get') {
      var { ObjectId } = require('mongodb');
      var job = await col.findOne({ _id: new ObjectId(body.id) });
      if (!job) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      job._id = job._id.toString();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ job }) };
    }

    // ACTION: updateStatus - update job status by _id
    if (action === 'updateStatus') {
      var { ObjectId } = require('mongodb');
      var result = await col.updateOne(
        { _id: new ObjectId(body.id) },
        { $set: { status: body.status, statusUpdatedAt: new Date(), lastActivityAt: new Date() },
          $push: { comments: { text: 'Status → ' + body.status, author: authUser.email, system: true, createdAt: new Date() } } }   // #604 activity
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateStatusByJobId - update job status by jobId (for web search results)
    if (action === 'updateStatusByJobId') {
      var result = await col.updateOne(
        { jobId: body.jobId },
        { $set: { status: body.status, statusUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateCountry - update detected country by _id
    if (action === 'updateCountry') {
      var { ObjectId } = require('mongodb');
      var result = await col.updateOne(
        { _id: new ObjectId(body.id) },
        { $set: { detectedCountry: body.country, countryUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateCountryByJobId - update detected country by jobId
    if (action === 'updateCountryByJobId') {
      var result = await col.updateOne(
        { jobId: body.jobId },
        { $set: { detectedCountry: body.country, countryUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateCompanyType - classify company
    if (action === 'updateCompanyType') {
      var { ObjectId } = require('mongodb');
      var result = await col.updateOne(
        { _id: new ObjectId(body.id) },
        { $set: { companyType: body.companyType, companyTypeUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: bulkUpdateCompanyType - classify multiple jobs for same company
    if (action === 'bulkUpdateCompanyType') {
      var compPattern = body.company.replace(/[®™©]/g, '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      var result = await col.updateMany(
        { company: { $regex: compPattern, $options: 'i' } },
        { $set: { companyType: body.companyType, companyTypeUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateCompanyName - rename company across all jobs
    if (action === 'updateCompanyName') {
      var oldName = body.oldName;
      var newName = body.newName;
      if (!newName) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'New name required' }) };
      var result = await col.updateMany(
        { company: oldName },
        { $set: { company: newName } }
      );
      // Also update contacts collection (only if oldName is not empty)
      if (oldName && oldName.trim()) {
        await db.collection('contacts').updateMany(
          { company: { $regex: '^' + oldName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', $options: 'i' } },
          { $set: { company: newName } }
        );
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: result.modifiedCount }) };
    }

    // ACTION: updateCompanyUrl - fix wrong company website for all jobs of same company
    if (action === 'updateCompanyUrl') {
      var compPattern = body.company.replace(/[®™©]/g, '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      var result = await col.updateMany(
        { company: { $regex: compPattern, $options: 'i' } },
        { $set: { companyUrl: body.companyUrl, companyUrlUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateField - update any editable field by _id
    if (action === 'updateField') {
      var { ObjectId } = require('mongodb');
      var allowed = ['jobType','salary','experience','location','remote','eligibility','margin'];
      if (allowed.indexOf(body.field) === -1) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Field not editable: ' + body.field }) };
      if (body.field === 'margin' && !(authRole === 'admin' || authRole === 'super_admin')) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Margin can be set by admin / super admin only' }) };   // #675
      var upd = {}; upd[body.field] = body.value; upd[body.field + 'UpdatedAt'] = new Date();
      var result = await col.updateOne({ _id: new ObjectId(body.id) }, { $set: upd });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ---- #613: updateJob — save the whole job profile (all editable fields incl. description) in one call ----
    if (action === 'updateJob') {
      var ujDoc2 = await findJobDoc(body.jobId || body.id);
      if (!ujDoc2) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var UJ_FIELDS = ['title', 'company', 'location', 'detectedCountry', 'jobType', 'remote', 'salary', 'experience', 'contractDuration', 'eligibility', 'margin',
                       'skills', 'certifications', 'compliance', 'tools', 'contact', 'applyLink', 'description', 'qualifications', 'responsibilities', 'benefits'];
      var f = body.fields || {}, setU = {}, changed = [];
      UJ_FIELDS.forEach(function (k) {
        if (!Object.prototype.hasOwnProperty.call(f, k)) return;
        if (k === 'margin' && !(authRole === 'admin' || authRole === 'super_admin')) return;   // #675: non-admin saves never touch margin
        var v = f[k];
        if (['qualifications', 'responsibilities', 'benefits'].indexOf(k) >= 0) { v = Array.isArray(v) ? v.map(String) : String(v || '').split('\n').map(function (x) { return x.trim(); }).filter(Boolean); }
        else v = (v == null) ? '' : String(v).slice(0, k === 'description' ? 60000 : 2000);
        var old = ujDoc2[k];
        if (JSON.stringify(old == null ? '' : old) !== JSON.stringify(v)) { setU[k] = v; changed.push(k); }
      });
      if (!changed.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: 0, changed: [] }) };
      if (setU.title !== undefined) setU.titleClean = setU.title;
      setU.updatedAt = new Date(); setU.updatedBy = authUser.email; setU.lastActivityAt = new Date();
      // description edited -> re-classify engagement and drop the cached AI formatting so it is regenerated from the new text
      var unsetU = {};
      if (setU.description !== undefined || setU.title !== undefined || setU.jobType !== undefined) {
        try { var eu = classifyEngagement(Object.assign({}, ujDoc2, setU)); setU.engagementModel = eu.model; setU.offshoreOk = eu.offshoreOk; setU.engagementEvidence = eu.evidence; setU.engagementAI = false; } catch (e) {}   // #636: AI re-runs on the next pass
      }
      if (setU.description !== undefined) { unsetU.descFormatted = ''; unsetU.descFormattedHash = ''; unsetU.descFormatVersion = ''; }
      var updU = { $set: setU, $push: { comments: { text: 'Job details edited: ' + changed.join(', '), author: authUser.email, system: true, createdAt: new Date() } } };
      if (Object.keys(unsetU).length) updU.$unset = unsetU;
      await col.updateOne({ _id: ujDoc2._id }, updU);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: 1, changed: changed, engagementModel: setU.engagementModel }) };
    }

    // ACTION: updateFieldByJobId - update any editable field by jobId
    if (action === 'updateFieldByJobId') {
      var allowed = ['jobType','salary','experience','location','remote','eligibility','margin'];
      if (allowed.indexOf(body.field) === -1) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Field not editable: ' + body.field }) };
      if (body.field === 'margin' && !(authRole === 'admin' || authRole === 'super_admin')) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Margin can be set by admin / super admin only' }) };   // #675
      var upd = {}; upd[body.field] = body.value; upd[body.field + 'UpdatedAt'] = new Date();
      var result = await col.updateOne({ jobId: body.jobId }, { $set: upd });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: updateNotes - add notes to a job
    if (action === 'updateNotes') {
      var { ObjectId } = require('mongodb');
      var result = await col.updateOne(
        { _id: new ObjectId(body.id) },
        { $set: { notes: body.notes, notesUpdatedAt: new Date() } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    // ACTION: stats - get dashboard statistics
    if (action === 'stats') {
      // #618: 10-minute server-side cache per scope — Dashboard and Contract Pipeline both call this and the
      // ~25 aggregations over the whole jobs collection were being recomputed on every tab switch.
      var _sfKey = JSON.stringify(scopeFilter() || {});
      var statsCache = db.collection('stats_cache');
      if (!body.force) {
        try { var hit = await statsCache.findOne({ key: 'stats|' + _sfKey }); if (hit && hit.at && hit.data) { hit.data._cachedAt = hit.at; if ((Date.now() - new Date(hit.at).getTime()) >= 10 * 60 * 1000) hit.data._stale = true; /* #735: saved figures are returned at once even when old; the page then asks for fresh ones in the background */ return { statusCode: 200, headers: hdrs, body: JSON.stringify(hit.data) }; } } catch (e) {}
      }
      ensureIndexes618(db);   // fire-and-forget, once per container
      // #330: scope stage prepended to every dashboard pipeline (empty = no restriction)
      var _sf = scopeFilter();
      var SM = _sf ? [{ $match: _sf }] : [];
      var scopedCount = _sf ? _sf : {};
      var totalJobs = col.countDocuments(scopedCount);
      var statusCounts = col.aggregate(SM.concat([
        { $group: { _id: '$status', count: { $sum: 1 } } }
      ])).toArray();
      var typeCounts = col.aggregate(SM.concat([
        { $match: { companyType: { $nin: [null, ''] } } },
        { $group: { _id: '$companyType', count: { $sum: 1 } } },
        { $sort: { count: -1 } }
      ])).toArray();
      var countryCounts = col.aggregate(SM.concat([
        { $match: { detectedCountry: { $ne: null } } },
        { $group: { _id: '$detectedCountry', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      var companyCounts = col.aggregate(SM.concat([
        { $project: { companyNorm: { $trim: { input: { $replaceAll: { input: { $replaceAll: { input: { $replaceAll: { input: { $toLower: '$company' }, find: '®', replacement: '' } }, find: '™', replacement: '' } }, find: '©', replacement: '' } } } }, companyUrl: 1 } },
        { $group: { _id: '$companyNorm', count: { $sum: 1 }, url: { $first: '$companyUrl' } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      companyCounts = await companyCounts;   // #618: started earlier, awaited on first use
      companyCounts.forEach(function(c) {
        if (c._id) c._id = c._id.replace(/\b\w/g, function(l) { return l.toUpperCase(); });
      });
      // Split comma-separated fields, normalize case, then count
      var certCounts = col.aggregate(SM.concat([
        { $match: { certifications: { $ne: 'See details' } } },
        { $project: { items: { $split: ['$certifications', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $toUpper: { $trim: { input: '$items' } } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      var complianceCounts = col.aggregate(SM.concat([
        { $match: { compliance: { $ne: 'See details' } } },
        { $project: { items: { $split: ['$compliance', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $toUpper: { $trim: { input: '$items' } } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      var toolsCounts = col.aggregate(SM.concat([
        { $match: { tools: { $ne: 'See details' } } },
        { $project: { items: { $split: ['$tools', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $toUpper: { $trim: { input: '$items' } } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      var locationCounts = col.aggregate(SM.concat([
        { $match: { location: { $ne: 'Remote' } } },
        { $group: { _id: '$location', count: { $sum: 1 }, country: { $first: '$detectedCountry' } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      // Append country name to location for display
      locationCounts = await locationCounts;   // #618: started earlier, awaited on first use
      locationCounts.forEach(function(l) {
        if (l.country && l.country !== 'Unknown' && l._id && l._id.indexOf(l.country) === -1) {
          l._id = l._id + ' (' + l.country + ')';
        }
      });
      var recentScans = col.aggregate(SM.concat([
        { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$dateScanned' } }, count: { $sum: 1 } } },
        { $sort: { _id: -1 } },
        { $limit: 14 }
      ])).toArray();

      // Partnership targets: companies with most openings, grouped by type
      var partnerTargets = col.aggregate(SM.concat([
        { $project: { companyNorm: { $trim: { input: { $toLower: { $replaceAll: { input: { $replaceAll: { input: { $replaceAll: { input: '$company', find: '®', replacement: '' } }, find: '™', replacement: '' } }, find: '©', replacement: '' } } } } }, companyType: 1, status: 1, location: 1, companyUrl: 1, companySize: 1 } },
        { $group: { _id: { company: '$companyNorm', type: '$companyType' }, count: { $sum: 1 },
          statuses: { $push: '$status' }, locations: { $addToSet: '$location' },
          companyUrl: { $first: '$companyUrl' }, companySize: { $first: '$companySize' } } },
        { $sort: { count: -1 } },
        { $limit: 20 }
      ])).toArray();
      // Title-case company names
      partnerTargets = await partnerTargets;   // #618: started earlier, awaited on first use
      partnerTargets.forEach(function(p) {
        if (p._id && p._id.company) p._id.company = p._id.company.replace(/\b\w/g, function(l) { return l.toUpperCase(); });
      });

      // Role distribution - case insensitive, normalize variants
      // #322: also compute average required experience (years) per role
      var roleCounts = col.aggregate(SM.concat([
        { $match: { titleClean: { $ne: null } } },
        { $project: {
          role: { $toLower: '$titleClean' },
          // Extract first number from experience text (e.g. "Minimum 8 years..." -> 8)
          expYears: {
            $let: {
              vars: { m: { $regexFind: { input: { $ifNull: ['$experience', ''] }, regex: /(\d+)/ } } },
              in: { $cond: [{ $ne: ['$$m', null] }, { $toInt: { $arrayElemAt: ['$$m.captures', 0] } }, null] }
            }
          }
        } },
        { $group: {
          _id: '$role',
          count: { $sum: 1 },
          avgExp: { $avg: '$expYears' }
        } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();

      // Per-role tool demand: which technologies does EACH role actually require?
      // Raw (role, tool) pairs here; canonicalization + top-10 + distinctiveness in JS below.
      var roleToolPairs = col.aggregate(SM.concat([
        { $match: { titleClean: { $ne: null }, tools: { $nin: [null, '', 'See details'] } } },
        { $project: { role: { $toLower: '$titleClean' }, items: { $split: ['$tools', ', '] } } },
        { $unwind: '$items' },
        { $group: { _id: { role: '$role', tool: { $toLower: '$items' } }, count: { $sum: 1 } } }
      ])).toArray();

      // #449: per-role skill demand (same shape as roleToolPairs, from the skills field)
      var roleSkillPairs = col.aggregate(SM.concat([
        { $match: { titleClean: { $ne: null }, skills: { $nin: [null, '', 'See details'] } } },
        { $project: { role: { $toLower: '$titleClean' }, items: { $split: ['$skills', ', '] } } },
        { $unwind: '$items' },
        { $group: { _id: { role: '$role', tool: { $toLower: '$items' } }, count: { $sum: 1 } } }
      ])).toArray();

      // #450: per-role certifications and compliance (same shape)
      var roleCertPairs = col.aggregate(SM.concat([
        { $match: { titleClean: { $ne: null }, certifications: { $nin: [null, '', 'See details'] } } },
        { $project: { role: { $toLower: '$titleClean' }, items: { $split: ['$certifications', ', '] } } },
        { $unwind: '$items' },
        { $group: { _id: { role: '$role', tool: { $toLower: '$items' } }, count: { $sum: 1 } } }
      ])).toArray();
      var roleCompPairs = col.aggregate(SM.concat([
        { $match: { titleClean: { $ne: null }, compliance: { $nin: [null, '', 'See details'] } } },
        { $project: { role: { $toLower: '$titleClean' }, items: { $split: ['$compliance', ', '] } } },
        { $unwind: '$items' },
        { $group: { _id: { role: '$role', tool: { $toLower: '$items' } }, count: { $sum: 1 } } }
      ])).toArray();

      // Skills distribution (comma-separated) - case insensitive
      var skillCounts = col.aggregate(SM.concat([
        { $match: { skills: { $ne: 'See details' } } },
        { $project: { items: { $split: ['$skills', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $toLower: { $trim: { input: '$items' } } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 15 }
      ])).toArray();

      // Salary distribution (count by ranges)
      var salaryJobs = col.aggregate(SM.concat([
        { $match: { salary: { $ne: 'Not disclosed' } } },
        { $group: { _id: '$salary', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();

      // Contract-specific aggregations
      var contractFilter = { jobType: 'Contract' };
      var contractTotal = col.countDocuments(applyScope(contractFilter));
      var contractNew = col.countDocuments(applyScope({ jobType: 'Contract', status: 'new' }));
      var contractByCountry = col.aggregate(SM.concat([
        { $match: contractFilter },
        { $group: { _id: '$detectedCountry', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])).toArray();
      var contractByCompany = col.aggregate(SM.concat([
        { $match: contractFilter },
        { $project: { companyNorm: { $toLower: { $replaceAll: { input: { $replaceAll: { input: { $replaceAll: { input: '$company', find: '\u00AE', replacement: '' } }, find: '\u2122', replacement: '' } }, find: '\u00A9', replacement: '' } } }, status: 1, location: 1, companyUrl: 1, salary: 1, companyType: 1, companySize: 1 } },
        { $group: { _id: '$companyNorm', count: { $sum: 1 }, statuses: { $push: '$status' }, locations: { $addToSet: '$location' }, companyUrl: { $first: '$companyUrl' }, salary: { $first: '$salary' }, companyType: { $first: '$companyType' }, companySize: { $first: '$companySize' } } },
        { $sort: { count: -1 } },
        { $limit: 25 }
      ])).toArray();
      contractByCompany = await contractByCompany;   // #618: started earlier, awaited on first use
      contractByCompany.forEach(function(c) {
        if (c._id) c._id = c._id.replace(/\b\w/g, function(l) { return l.toUpperCase(); });
      });
      var contractSkills = col.aggregate(SM.concat([
        { $match: { jobType: 'Contract', tools: { $type: 'string', $nin: ['', 'See details'] } } },
        { $project: { items: { $split: ['$tools', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $toUpper: { $trim: { input: '$items' } } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 20 }
      ])).toArray();
      var contractCerts = col.aggregate(SM.concat([
        { $match: { jobType: 'Contract', certifications: { $type: 'string', $nin: ['', 'See details'] } } },
        { $project: { items: { $split: ['$certifications', ', '] } } },
        { $unwind: '$items' },
        { $match: { items: { $ne: '' } } },
        { $group: { _id: { $trim: { input: '$items' } }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 15 }
      ])).toArray();
      // Average hourly rate for contracts (convert all to hourly USD)
      var contractSalaries = col.find(applyScope({ jobType: 'Contract', salary: { $ne: 'Not disclosed' } })).project({ salary: 1 }).limit(200).toArray();
      // #618: all dashboard aggregations were started concurrently above; resolve them here (already-resolved ones pass through)
      var __st = await Promise.all([totalJobs, statusCounts, typeCounts, countryCounts, companyCounts, certCounts, complianceCounts, toolsCounts, locationCounts, recentScans, partnerTargets, roleCounts, roleToolPairs, roleSkillPairs, roleCertPairs, roleCompPairs, skillCounts, salaryJobs, contractTotal, contractNew, contractByCountry, contractByCompany, contractSkills, contractCerts, contractSalaries]);
      totalJobs = __st[0]; statusCounts = __st[1]; typeCounts = __st[2]; countryCounts = __st[3]; companyCounts = __st[4]; certCounts = __st[5]; complianceCounts = __st[6]; toolsCounts = __st[7]; locationCounts = __st[8]; recentScans = __st[9]; partnerTargets = __st[10]; roleCounts = __st[11]; roleToolPairs = __st[12]; roleSkillPairs = __st[13]; roleCertPairs = __st[14]; roleCompPairs = __st[15]; skillCounts = __st[16]; salaryJobs = __st[17]; contractTotal = __st[18]; contractNew = __st[19]; contractByCountry = __st[20]; contractByCompany = __st[21]; contractSkills = __st[22]; contractCerts = __st[23]; contractSalaries = __st[24];
      var avgRate = '-';
      if (contractSalaries.length > 0) {
        var hourlyRates = [];
        contractSalaries.forEach(function(s) {
          var sal = s.salary || '';
          var m = sal.match(/([\$£€])\s*([\d,]+(?:\.\d{1,2})?)/);
          if (!m) return;
          var amount = parseFloat(m[2].replace(/,/g, ''));
          if (isNaN(amount) || amount === 0) return;
          // Convert currency to USD (approximate)
          if (m[1] === '£') amount *= 1.27;
          else if (m[1] === '€') amount *= 1.08;
          // Convert period to hourly (assuming 2080 hrs/yr, 160 hrs/mo, 8 hrs/day, 40 hrs/wk)
          if (/\/yr/i.test(sal)) amount = amount / 2080;
          else if (/\/mo/i.test(sal)) amount = amount / 160;
          else if (/\/day/i.test(sal)) amount = amount / 8;
          else if (/\/wk/i.test(sal)) amount = amount / 40;
          // /hr is already hourly
          if (amount > 0 && amount < 500) hourlyRates.push(amount); // sanity check
        });
        if (hourlyRates.length > 0) {
          var sum = 0; hourlyRates.forEach(function(r) { sum += r; });
          avgRate = '$' + Math.round(sum / hourlyRates.length) + '/hr';
        }
      }

      // Post-process: title-case, merge variants
      function titleCase(s) {
        if (!s) return 'Unknown';
        // Keep acronyms uppercase
        var acronyms = ['SIEM','SOAR','EDR','XDR','NDR','IDS','IPS','DLP','WAF','CASB','CSPM','CWPP','CNAPP','IAM','PAM','MFA','SSO','UEBA','KQL','SPL','SOC','NIST','MITRE','CISSP','CISM','CISA','CEH','OSCP','OSCE','CCSP','CCNA','CCNP','GCIH','GCIA','GSEC','GREM','GPEN','GIAC','SANS','ITIL','TOGAF','HIPAA','GDPR','FISMA','CMMC','CCPA','COBIT','DFARS','ITAR','FAIR','ISMS','OCTAVE','STRIDE','DREAD','CRISC','CGEIT','SSCP','CPTS','PNPT','HITRUST','AWS','GCP','API','SDK','CI','CD','DNS','TCP','UDP','HTTP','HTTPS','SSH','VPN','TLS','SSL'];
        return s.replace(/\w\S*/g, function(t) {
          var upper = t.toUpperCase();
          if (acronyms.indexOf(upper) !== -1) return upper;
          if (/^(SC|AZ|MS)-\d+$/i.test(t)) return t.toUpperCase();
          if (/^(NIST|ISO|PCI|SOC|CIS|CSA|TIC|NERC)/i.test(t)) return t.toUpperCase();
          return t.charAt(0).toUpperCase() + t.slice(1).toLowerCase();
        });
      }
      // Merge known variants
      var VARIANTS = {
        // Role synonym merges (user observation): these are the SAME role under
        // different market names, so they must be ONE series in the trend graph.
        // 'SOC Analyst' stays separate from 'Security Analyst' deliberately —
        // shift-based alert triage is a distinct operational role.
        'soc analyst': 'SOC Analyst',
        'security operations center analyst': 'SOC Analyst',
        'security operations center (soc) analyst': 'SOC Analyst',
        'security operations analyst': 'SOC Analyst',
        'cyber security operations center analyst': 'SOC Analyst',
        'security analyst': 'Security Analyst',
        'cybersecurity analyst': 'Security Analyst',
        'cyber security analyst': 'Security Analyst',
        'information security analyst': 'Security Analyst',
        'it security analyst': 'Security Analyst',
        'security engineer': 'Security Engineer',
        'cybersecurity engineer': 'Security Engineer',
        'cyber security engineer': 'Security Engineer',
        'information security engineer': 'Security Engineer',
        'it security engineer': 'Security Engineer',
        'microsoft sentinel': 'Microsoft Sentinel',
        'azure sentinel': 'Microsoft Sentinel',
        'microsoft defender': 'Microsoft Defender',
        'microsoft defender for endpoint': 'Microsoft Defender for Endpoint',
        'ids/ips': 'IDS/IPS',
        'ids / ips': 'IDS/IPS',
        'nist sp 800-53': 'NIST SP 800-53',
        'nist sp 800-61': 'NIST SP 800-61',
        'nist sp 800-171': 'NIST SP 800-171',
        'nist csf': 'NIST CSF',
        'nist rmf': 'NIST RMF',
        'mitre att&ck': 'MITRE ATT&CK',
        'mitre att&amp;ck': 'MITRE ATT&CK',
        'zero trust': 'Zero Trust',
        'pci-dss': 'PCI-DSS',
        'pci dss': 'PCI-DSS',
        'soc 2': 'SOC 2',
        'ci/cd': 'CI/CD', 'sast': 'SAST', 'dast': 'DAST', 'devsecops': 'DevSecOps',
        'rbac': 'RBAC', 'grc': 'GRC', 'osint': 'OSINT', 'api': 'API', 'iot': 'IoT', 'ot': 'OT',
        'mitre att&ck': 'MITRE ATT&CK', 'mitre': 'MITRE',
        'tcp/ip': 'TCP/IP', 'dns': 'DNS', 'vpn': 'VPN', 'ipsec': 'IPSec', 'ids/ips': 'IDS/IPS',
        'soc2': 'SOC 2',
        'cyber kill chain': 'Cyber Kill Chain',
        'owasp top 10': 'OWASP Top 10',
        'cis controls': 'CIS Controls',
        'cis benchmarks': 'CIS Benchmarks',
        'fair': 'FAIR',
        'isms': 'ISMS',
        'octave': 'OCTAVE',
        'stride': 'STRIDE',
        'dread': 'DREAD',
        'itar': 'ITAR',
        'glba': 'GLBA',
        'ferpa': 'FERPA',
        'dfars': 'DFARS',
        'fisma': 'FISMA',
        'hipaa': 'HIPAA',
        'gdpr': 'GDPR',
        'ccpa': 'CCPA',
        'sox': 'SOX',
        'cobit': 'COBIT',
        'hitrust': 'HITRUST',
        'fedramp': 'FedRAMP',
        'cmmc': 'CMMC',
        'giac': 'GIAC',
        'sans': 'SANS',
        'crisc': 'CRISC',
        'cgeit': 'CGEIT',
        'sscp': 'SSCP',
        'cpts': 'CPTS',
        'ejpt': 'eJPT',
        'ecppt': 'eCPPT',
        'pnpt': 'PNPT',
        'oscp': 'OSCP',
        'osce': 'OSCE',
        'gpen': 'GPEN',
        'gcih': 'GCIH',
        'gcia': 'GCIA',
        'gsec': 'GSEC',
        'grem': 'GREM',
        'incident response': 'Incident Response',
        'threat hunting': 'Threat Hunting',
        'threat intelligence': 'Threat Intelligence',
        'threat detection': 'Threat Detection',
        'vulnerability management': 'Vulnerability Management',
        'penetration testing': 'Penetration Testing',
        'cloud security': 'Cloud Security',
        'network security': 'Network Security',
        'security operations': 'Security Operations',
        'digital forensics': 'Digital Forensics',
        'malware analysis': 'Malware Analysis',
        'detection engineering': 'Detection Engineering',
        'security monitoring': 'Security Monitoring',
        'log analysis': 'Log Analysis',
        'alert triage': 'Alert Triage',
        'risk assessment': 'Risk Assessment',
        'security architecture': 'Security Architecture',
        'security engineering': 'Security Engineering',
        'endpoint security': 'Endpoint Security',
        'email security': 'Email Security',
        'container security': 'Container Security',
        'soc analyst': 'SOC Analyst',
        'security engineer': 'Security Engineer',
        'security architect': 'Security Architect',
        'siem engineer': 'SIEM Engineer',
        'threat hunter': 'Threat Hunter',
        'cloud security engineer': 'Cloud Security Engineer',
        'incident responder': 'Incident Responder',
        'aws': 'AWS',
        'amazon web services': 'Amazon Web Services',
        'guardduty': 'GuardDuty',
        'aws security hub': 'AWS Security Hub',
        'aws cloudtrail': 'AWS CloudTrail',
        'gcp': 'GCP',
        'google cloud platform': 'Google Cloud Platform',
        'google cloud': 'Google Cloud',
        'security command center': 'Security Command Center',
        'google chronicle': 'Google Chronicle',
        'azure': 'Azure',
        'prisma cloud': 'Prisma Cloud',
        'wiz': 'Wiz',
        'terraform': 'Terraform',
        'ansible': 'Ansible',
        'kubernetes': 'Kubernetes',
        'docker': 'Docker',
        'jenkins': 'Jenkins',
      };
      function normList(arr) {
        if (!arr) return [];
        var merged = {};
        arr.forEach(function(item) {
          var key = (item._id || '').toLowerCase().trim();
          var display = VARIANTS[key] || titleCase(item._id || '');
          if (!merged[display]) merged[display] = 0;
          merged[display] += item.count;
        });
        return Object.keys(merged).map(function(k) { return { _id: k, count: merged[k] }; })
          .sort(function(a, b) { return b.count - a.count; });
      }

      certCounts = normList(certCounts);
      complianceCounts = normList(complianceCounts);
      toolsCounts = normList(toolsCounts);
      skillCounts = normList(skillCounts);
      // #327: normalize roles but preserve weighted-average experience
      (function normRolesWithExp() {
        var merged = {};
        roleCounts.forEach(function(item) {
          var key = (item._id || '').toLowerCase().trim();
          var display = VARIANTS[key] || titleCase(item._id || '');
          if (!merged[display]) merged[display] = { count: 0, expSum: 0, expCount: 0 };
          merged[display].count += item.count;
          if (item.avgExp && item.avgExp > 0) {
            // weight by job count to get a true average across merged variants
            merged[display].expSum += item.avgExp * item.count;
            merged[display].expCount += item.count;
          }
        });
        roleCounts = Object.keys(merged).map(function(k) {
          var m = merged[k];
          return { _id: k, count: m.count, avgExp: m.expCount > 0 ? (m.expSum / m.expCount) : null };
        }).sort(function(a, b) { return b.count - a.count; });
      })();
      // Per-role top tools: canonicalize role (VARIANTS) + tool names, merge, take top 10.
      // A tool is DISTINCTIVE for a role when its share within that role is ≥2× its share
      // across all roles — that's what technically differentiates roles from each other.
      function buildPerRole(pairs, topN) {
        var byRole = {}, roleTotals = {}, globalT = {}, globalTotal = 0;
        pairs.forEach(function (pr) {
          var rKey = (pr._id.role || '').toLowerCase().trim();
          var role = VARIANTS[rKey] || titleCase(pr._id.role || '');
          var tKey = (pr._id.tool || '').toLowerCase().trim();
          if (!tKey) return;
          var item = VARIANTS[tKey] || titleCase(pr._id.tool || '');
          if (!byRole[role]) { byRole[role] = {}; roleTotals[role] = 0; }
          byRole[role][item] = (byRole[role][item] || 0) + pr.count;
          roleTotals[role] += pr.count;
          globalT[item] = (globalT[item] || 0) + pr.count;
          globalTotal += pr.count;
        });
        var out = {};
        Object.keys(byRole).forEach(function (role) {
          out[role] = Object.keys(byRole[role]).map(function (t) {
            var c = byRole[role][t];
            var shareInRole = c / (roleTotals[role] || 1);
            var shareGlobal = (globalT[t] || 0) / (globalTotal || 1);
            return { t: t, c: c, d: (c >= 3 && shareInRole >= 2 * shareGlobal) };
          }).sort(function (a, b) { return b.c - a.c; }).slice(0, topN);
        });
        return out;
      }
      var perRoleTools = buildPerRole(roleToolPairs, 10);
      var perRoleSkills = buildPerRole(roleSkillPairs, 5);   // #449
      var perRoleCerts = buildPerRole(roleCertPairs, 5);     // #450
      var perRoleComp = buildPerRole(roleCompPairs, 5);      // #450
      var roleTools = [];
      var _allRoles = {};
      [perRoleTools, perRoleSkills, perRoleCerts, perRoleComp].forEach(function (mp) {
        Object.keys(mp).forEach(function (r) { _allRoles[r] = 1; });
      });
      Object.keys(_allRoles).forEach(function (role) {
        roleTools.push({ role: role,
          tools: perRoleTools[role] || [], skills: perRoleSkills[role] || [],
          certs: perRoleCerts[role] || [], compliance: perRoleComp[role] || [] });
      });
      contractSkills = normList(contractSkills);
      contractCerts = normList(contractCerts);

      var statsOut = {
        totalJobs, statusCounts, typeCounts, countryCounts, companyCounts,
        certCounts, complianceCounts, toolsCounts, locationCounts, recentScans,
        partnerTargets, roleCounts, skillCounts, salaryJobs, roleTools,
        contractTotal, contractNew, contractByCountry, contractByCompany, contractSkills, contractCerts, avgRate,
        _scope: { role: authRole, countries: authScope.countries, regions: authScope.regions, scoped: scopeFilter() !== null }
      };
      try { await statsCache.updateOne({ key: 'stats|' + _sfKey }, { $set: { key: 'stats|' + _sfKey, data: statsOut, at: new Date() } }, { upsert: true }); } catch (e) {}
      return { statusCode: 200, headers: hdrs, body: JSON.stringify(statsOut) };
    }

    // ACTION: reExtract - re-process all jobs to update extracted fields from stored descriptions
    // #176: Contact management
    // #646: company names carry ®/™/© inconsistently ("TekWissen ®" on jobs, "TekWissen" typed) — match either form
    function companyRe(name) {
      var core = String(name || '').replace(/[®™©]/g, '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+');
      return { $regex: '^\\s*' + core + '\\s*[®™©]?\\s*$', $options: 'i' };
    }
    if (action === 'saveContacts') {
      var contactsCol = db.collection('contacts');
      var contacts = body.contacts || [];
      var company = String(body.company || '').replace(/[®™©]/g, '').trim();
      if (!company || !contacts.length) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Company and contacts required' }) };
      var compRe = companyRe(company);
      // Cap at 20 contacts per company
      var MAX_CONTACTS = 20;
      var existingCount = await contactsCol.countDocuments({ company: compRe });
      var allowedNew = Math.max(0, MAX_CONTACTS - existingCount);
      if (allowedNew === 0) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: 0, message: 'Contact limit (20) reached for ' + company + '. Delete some first.' }) };
      contacts = contacts.slice(0, allowedNew);
      var ops = contacts.map(function(c) {
        var hasEmail = c.email && c.email !== 'N/A' && c.email !== '';
        if (hasEmail) c.email = String(c.email).trim().toLowerCase();
        // #676: a person is the same contact unless they carry a DIFFERENT email.
        //   incoming with email  -> matches an existing row with that email, OR the same name with no email yet (fills it in)
        //   incoming without email -> matches the same name regardless of email (never creates a second row)
        var nameRe = { $regex: '^\\s*' + String(c.name || '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+') + '\\s*$', $options: 'i' };
        var matchFilter = hasEmail
          ? { company: compRe, $or: [{ email: c.email }, { name: nameRe, $or: [{ email: { $in: ['', null, 'N/A'] } }, { email: { $exists: false } }] }] }
          : { company: compRe, name: nameRe };
        return { updateOne: { filter: matchFilter,
          update: { $set: Object.assign({ company: company, name: c.name, designation: c.designation || 'N/A', source: c.source || 'Manual', updatedAt: new Date() }, hasEmail ? { email: c.email } : {}, c.linkedin ? { linkedin: c.linkedin } : {}),   // #676: never overwrite a known email/linkedin with blank
            $setOnInsert: { createdAt: new Date() } }, upsert: true } };
      });
      var result = await contactsCol.bulkWrite(ops, { ordered: false });
      var savedCount = (result.upsertedCount || 0) + (result.modifiedCount || 0);
      // Also update the contact field on matching jobs
      var contactStr = contacts.map(function(c) { return c.name + ' (' + c.designation + (c.email && c.email !== 'N/A' ? ' - ' + c.email : '') + ')'; }).join(', ');
      await col.updateMany({ company: compRe }, { $set: { contact: contactStr } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: contacts.length, upserted: result.upsertedCount || 0, modified: result.modifiedCount || 0, contactStr: contactStr }) };
    }

    // Get unique companies (for bulk enrichment)
    // Get companies needing enrichment (missing size OR type OR LinkedIn)
    if (action === 'getCompaniesNeedingEnrichment') {
      var skip = body.skip || 0;
      var limit = body.limit || 20;
      var companies = await col.aggregate([
        { $match: { company: { $ne: null } } },
        { $group: {
          _id: { $toLower: '$company' },
          company: { $first: '$company' },
          companySize: { $max: '$companySize' },
          companyType: { $first: { $cond: [{ $and: [{ $ne: ['$companyType', ''] }, { $ne: ['$companyType', null] }] }, '$companyType', null] } },
          companyLinkedin: { $first: { $cond: [{ $and: [{ $ne: ['$companyLinkedin', ''] }, { $ne: ['$companyLinkedin', null] }] }, '$companyLinkedin', null] } },
          companyUrl: { $first: { $cond: [{ $and: [{ $ne: ['$companyUrl', ''] }, { $ne: ['$companyUrl', null] }, { $not: { $regexMatch: { input: { $ifNull: ['$companyUrl', ''] }, regex: /google\.com\/search/ } } }] }, '$companyUrl', null] } },
          jobCount: { $sum: 1 }
        } },
        { $match: { $or: [
          { companySize: { $in: [null, 0] } },
          { companyType: null },
          { companyLinkedin: null }
        ] } },
        { $sort: { jobCount: -1 } },
        { $skip: skip },
        { $limit: limit }
      ]).toArray();
      var totalCount = await col.aggregate([
        { $match: { company: { $ne: null } } },
        { $group: { _id: { $toLower: '$company' }, companySize: { $max: '$companySize' }, companyType: { $first: { $cond: [{ $and: [{ $ne: ['$companyType', ''] }, { $ne: ['$companyType', null] }] }, '$companyType', null] } }, companyLinkedin: { $first: { $cond: [{ $and: [{ $ne: ['$companyLinkedin', ''] }, { $ne: ['$companyLinkedin', null] }] }, '$companyLinkedin', null] } } } },
        { $match: { $or: [{ companySize: { $in: [null, 0] } }, { companyType: null }, { companyLinkedin: null }] } },
        { $count: 'total' }
      ]).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companies: companies, total: totalCount[0] ? totalCount[0].total : 0 }) };
    }

    // Collections that participate in backup/restore (add future data collections here)
    var BACKUP_COLLECTIONS = ['jobs', 'contacts', 'consultant_profiles', 'settings'];

    // ACTION: backupJobs - snapshot all data collections into timestamped backups, keep last 5 sets
    if (action === 'backupJobs') {
      var label = (body.label || 'manual').replace(/[^a-zA-Z0-9_]/g, '').slice(0, 30);
      var ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      var setId = ts + '_' + label; // identifies this backup set

      var collectionsBackedUp = [];
      for (var bc = 0; bc < BACKUP_COLLECTIONS.length; bc++) {
        var srcName = BACKUP_COLLECTIONS[bc];
        var backupColl = srcName + '_backup_' + setId;
        try {
          await db.collection(srcName).aggregate([{ $match: {} }, { $out: backupColl }]).toArray();
          var cnt = await db.collection(backupColl).countDocuments({});
          collectionsBackedUp.push({ source: srcName, backupName: backupColl, count: cnt });
        } catch (e) {
          collectionsBackedUp.push({ source: srcName, backupName: backupColl, count: 0, error: e.message });
        }
      }

      var registry = db.collection('_backups_registry');
      await registry.insertOne({
        setId: setId, label: label, createdAt: new Date(),
        collections: collectionsBackedUp,
        createdBy: (authUser && authUser.email) || 'unknown'
      });

      // Prune: keep last 5 backup SETS (drop their collections + registry entries)
      var allSets = await registry.find({}).sort({ createdAt: -1 }).toArray();
      var pruned = 0;
      for (var si = 5; si < allSets.length; si++) {
        var oldSet = allSets[si];
        (oldSet.collections || []).forEach(async function(c) {
          try { await db.collection(c.backupName).drop(); } catch (e) {}
        });
        await registry.deleteOne({ _id: oldSet._id });
        pruned++;
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ setId: setId, collections: collectionsBackedUp, pruned: pruned }) };
    }

    // ACTION: listBackups - list available backup sets with their collections
    if (action === 'listBackups') {
      var registry = db.collection('_backups_registry');
      var backups = await registry.find({}).sort({ createdAt: -1 }).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ backups: backups }) };
    }

    // ACTION: restoreJobs - restore ONE collection from a backup set
    if (action === 'restoreJobs') {
      var setId = body.setId;
      var sourceCollection = body.sourceCollection; // which collection to restore (e.g. 'jobs' or 'contacts')
      if (!setId || !sourceCollection) {
        return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'setId and sourceCollection required' }) };
      }
      if (BACKUP_COLLECTIONS.indexOf(sourceCollection) === -1) {
        return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Collection not allowed for restore' }) };
      }
      var registry = db.collection('_backups_registry');
      var entry = await registry.findOne({ setId: setId });
      if (!entry) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Backup set not found' }) };

      var collEntry = (entry.collections || []).find(function(c) { return c.source === sourceCollection; });
      if (!collEntry) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Collection not in this backup' }) };

      // Safety: snapshot CURRENT state of just this collection before restoring
      var preTs = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      var preName = sourceCollection + '_backup_' + preTs + '_prerestore';
      await db.collection(sourceCollection).aggregate([{ $match: {} }, { $out: preName }]).toArray();
      var preCount = await db.collection(preName).countDocuments({});
      await registry.insertOne({
        setId: preTs + '_prerestore', label: 'prerestore', createdAt: new Date(),
        collections: [{ source: sourceCollection, backupName: preName, count: preCount }],
        createdBy: (authUser && authUser.email) || 'unknown'
      });

      // Restore: replace the live collection with the backup contents
      await db.collection(collEntry.backupName).aggregate([{ $match: {} }, { $out: sourceCollection }]).toArray();
      var restoredCount = await db.collection(sourceCollection).countDocuments({});

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        restored: restoredCount, collection: sourceCollection,
        fromSet: setId, safetySnapshot: preName
      })};
    }

    // ACTION: getTopCompaniesNeedingSize - top-N companies by job count that lack size
    if (action === 'getTopCompaniesNeedingSize') {
      var topN = Math.min(body.topN || 100, 200);
      var companies = await col.aggregate([
        { $match: { company: { $nin: [null, ''] } } },
        { $group: {
          _id: '$company',
          jobCount: { $sum: 1 },
          maxSize: { $max: '$companySize' },
          companyLinkedin: { $first: { $cond: [{ $and: [{ $ne: ['$companyLinkedin', ''] }, { $ne: ['$companyLinkedin', null] }] }, '$companyLinkedin', null] } },
          companyUrl: { $first: { $cond: [{ $and: [{ $ne: ['$companyUrl', ''] }, { $ne: ['$companyUrl', null] }, { $not: { $regexMatch: { input: { $ifNull: ['$companyUrl', ''] }, regex: /google\.com\/search/ } } }] }, '$companyUrl', null] } }
        } },
        // Only companies that still lack a real size
        { $match: { $or: [{ maxSize: { $in: [null, 0] } }, { maxSize: { $exists: false } }] } },
        { $sort: { jobCount: -1 } },
        { $limit: topN }
      ]).toArray();
      var withLinkedin = companies.filter(function(c){ return c.companyLinkedin; }).length;
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companies: companies, total: companies.length, withLinkedin: withLinkedin }) };
    }

    // ACTION: getCompaniesBySize - list companies whose jobs have a specific size (for targeted re-enrichment)
    if (action === 'getCompaniesBySize') {
      var targetSize = body.targetSize;
      var sizeMatch;
      if (targetSize === 0 || targetSize === '0') {
        sizeMatch = { $or: [{ companySize: { $in: [null, 0, ''] } }, { companySize: { $exists: false } }] };
      } else {
        sizeMatch = { companySize: parseInt(targetSize) };
      }
      var companies = await col.aggregate([
        { $match: sizeMatch },
        { $match: { company: { $nin: [null, ''] } } },
        { $group: {
          _id: '$company',
          companyLinkedin: { $first: { $cond: [{ $and: [{ $ne: ['$companyLinkedin', ''] }, { $ne: ['$companyLinkedin', null] }] }, '$companyLinkedin', null] } },
          jobCount: { $sum: 1 }
        } },
        { $sort: { jobCount: -1 } }
      ]).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companies: companies, total: companies.length }) };
    }

    // ACTION: clearContaminatedSize - clear a wrong company size that contaminated many companies
    if (action === 'clearContaminatedSize') {
      var badSize = body.badSize || 220;
      // Clear the size on jobs where it matches the bad value (it was wrongly propagated)
      var result = await col.updateMany(
        { companySize: badSize },
        { $unset: { companySize: '' } }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ cleared: result.modifiedCount, badSize: badSize }) };
    }

    // ACTION: propagateCompanyData - copy known-good URL/LinkedIn/size/type across all jobs of same company
    if (action === 'propagateCompanyData') {
      // Group by company, find the best (non-empty, non-google) values
      var groups = await col.aggregate([
        { $match: { company: { $nin: [null, ''] } } },
        { $group: {
          _id: '$company',
          bestUrl: { $max: { $cond: [{ $and: [
            { $ne: ['$companyUrl', ''] }, { $ne: ['$companyUrl', null] },
            { $not: { $regexMatch: { input: { $ifNull: ['$companyUrl', ''] }, regex: /google\.com\/search/ } } }
          ] }, '$companyUrl', null] } },
          bestLinkedin: { $max: { $cond: [{ $and: [{ $ne: ['$companyLinkedin', ''] }, { $ne: ['$companyLinkedin', null] }] }, '$companyLinkedin', null] } },
          bestSize: { $max: '$companySize' },
          bestType: { $max: { $cond: [{ $and: [{ $ne: ['$companyType', ''] }, { $ne: ['$companyType', null] }] }, '$companyType', null] } },
          jobCount: { $sum: 1 }
        } },
        // Only companies with 2+ jobs AND some good data to propagate (single-job companies have nothing to propagate to)
        { $match: { jobCount: { $gt: 1 }, $or: [
          { bestUrl: { $ne: null } }, { bestLinkedin: { $ne: null } },
          { bestSize: { $gt: 0 } }, { bestType: { $ne: null } }
        ] } }
      ]).toArray();

      // Build bulk operations (one updateMany per fill-type per company, batched)
      var ops = [];
      for (var gi = 0; gi < groups.length; gi++) {
        var g = groups[gi];
        if (g.bestUrl) {
          ops.push({ updateMany: {
            filter: { company: g._id, $or: [{ companyUrl: { $in: [null, ''] } }, { companyUrl: { $exists: false } }, { companyUrl: { $regex: /google\.com\/search/ } }] },
            update: { $set: { companyUrl: g.bestUrl } }
          }});
        }
        if (g.bestLinkedin) {
          ops.push({ updateMany: {
            filter: { company: g._id, $or: [{ companyLinkedin: { $in: [null, ''] } }, { companyLinkedin: { $exists: false } }] },
            update: { $set: { companyLinkedin: g.bestLinkedin } }
          }});
        }
        if (g.bestSize && g.bestSize > 0) {
          ops.push({ updateMany: {
            filter: { company: g._id, $or: [{ companySize: { $in: [null, 0, ''] } }, { companySize: { $exists: false } }] },
            update: { $set: { companySize: g.bestSize } }
          }});
        }
        if (g.bestType) {
          ops.push({ updateMany: {
            filter: { company: g._id, $or: [{ companyType: { $in: [null, ''] } }, { companyType: { $exists: false } }] },
            update: { $set: { companyType: g.bestType } }
          }});
        }
      }

      var jobsUpdated = 0;
      if (ops.length) {
        // Execute in chunks of 500 ops to stay within limits
        for (var ci = 0; ci < ops.length; ci += 500) {
          var chunk = ops.slice(ci, ci + 500);
          var res = await col.bulkWrite(chunk, { ordered: false });
          jobsUpdated += (res.modifiedCount || 0);
        }
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companiesUpdated: groups.length, jobsUpdated: jobsUpdated }) };
    }

    // Update company fields ONLY if currently empty (safe — never overwrites)
    if (action === 'updateCompanyIfEmpty') {
      var company = body.company;
      var updates = body.updates || {}; // {companySize, companyType, companyLinkedin, companyUrl}
      if (!company) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No company name' }) };

      var setFields = {};
      var filter = { company: { $regex: company.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' } };

      // Only update fields that are currently empty in DB
      if (updates.companySize && updates.companySize > 0) {
        // Use $max to only increase, never decrease
        await col.updateMany(
          { ...filter, $or: [{ companySize: { $in: [null, 0, ''] } }, { companySize: { $exists: false } }] },
          { $set: { companySize: updates.companySize } }
        );
      }
      if (updates.companyType) {
        await col.updateMany(
          { ...filter, $or: [{ companyType: { $in: [null, ''] } }, { companyType: { $exists: false } }] },
          { $set: { companyType: updates.companyType } }
        );
      }
      if (updates.companyLinkedin) {
        await col.updateMany(
          { ...filter, $or: [{ companyLinkedin: { $in: [null, ''] } }, { companyLinkedin: { $exists: false } }] },
          { $set: { companyLinkedin: updates.companyLinkedin } }
        );
      }
      if (updates.companyUrl) {
        await col.updateMany(
          { ...filter, $or: [{ companyUrl: { $in: [null, ''] } }, { companyUrl: { $exists: false } }, { companyUrl: { $regex: /google\.com\/search/ } }] },
          { $set: { companyUrl: updates.companyUrl } }
        );
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: true, company: company }) };
    }

    // ===== USER MANAGEMENT ACTIONS =====

    // ACTION: listUsers - get all users (admin/super_admin only)
    if (action === 'listUsers') {
      if (authUser) {
        var reqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser || (reqUser.role !== 'super_admin' && reqUser.role !== 'admin')) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Admin access required' }) };
        }
      }
      var users = await db.collection('users').find({}).sort({ createdAt: 1 }).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ users: users }) };
    }

    // ACTION: addUser - create a new user (admin/super_admin only)
    if (action === 'addUser') {
      if (authUser) {
        var reqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser || (reqUser.role !== 'super_admin' && reqUser.role !== 'admin')) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Admin access required' }) };
        }
        // Only super_admin can create super_admin users
        if (body.role === 'super_admin' && reqUser.role !== 'super_admin') {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Only Super Admin can assign Super Admin role' }) };
        }
      }
      var email = (body.email || '').toLowerCase().trim();
      if (!email) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Email is required' }) };
      // Check if user already exists
      var existing = await db.collection('users').findOne({ email: email });
      if (existing) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'User ' + email + ' already exists', user: existing }) };
      var newUser = {
        email: email,
        name: body.name || '',
        entraId: body.entraId || '',
        userType: body.userType || 'internal',
        externalCompany: body.externalCompany || null,
        department: body.department || '',
        groups: body.groups || [],
        role: body.role || 'analyst',
        status: body.status || 'active',
        preferences: {},
        invitedBy: authUser ? authUser.email : null,
        lastLogin: null,
        createdAt: new Date(),
        updatedAt: new Date()
      };
      var result = await db.collection('users').insertOne(newUser);
      newUser._id = result.insertedId;
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ user: newUser, created: true }) };
    }

    // ACTION: updateUser - update role/status/groups (admin/super_admin only)
    if (action === 'updateUser') {
      if (authUser) {
        var reqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser || (reqUser.role !== 'super_admin' && reqUser.role !== 'admin')) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Admin access required' }) };
        }
        if (body.updates && body.updates.role === 'super_admin' && reqUser.role !== 'super_admin') {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Only Super Admin can assign Super Admin role' }) };
        }
      }
      var ObjectId = require('mongodb').ObjectId;
      var userId = body.userId;
      var updates = body.updates || {};
      updates.updatedAt = new Date();
      await db.collection('users').updateOne({ _id: new ObjectId(userId) }, { $set: updates });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: true }) };
    }

    // ACTION: deleteUser - remove a user (admin/super_admin only)
    if (action === 'deleteUser') {
      if (authUser) {
        var reqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser || (reqUser.role !== 'super_admin' && reqUser.role !== 'admin')) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Admin access required' }) };
        }
      }
      var ObjectId2 = require('mongodb').ObjectId;
      // Prevent deleting yourself
      var targetUser = await db.collection('users').findOne({ _id: new ObjectId2(body.userId) });
      if (targetUser && authUser && targetUser.email === authUser.email) {
        return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Cannot delete your own account' }) };
      }
      // Prevent non-super deleting super_admin
      if (targetUser && targetUser.role === 'super_admin') {
        var delReqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!delReqUser || delReqUser.role !== 'super_admin') {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Only Super Admin can remove Super Admin users' }) };
        }
      }
      await db.collection('users').deleteOne({ _id: new ObjectId2(body.userId) });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ deleted: true }) };
    }

    // ACTION: deleteCompanyContacts - delete all contacts for a company
    if (action === 'deleteCompanyContacts') {
      var company = (body.company || '').trim();
      if (!company) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Company name required' }) };
      var contactsCol = db.collection('contacts');
      var result = await contactsCol.deleteMany({ company: { $regex: '^' + company.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', $options: 'i' } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ deleted: result.deletedCount, company: company }) };
    }

    // ACTION: fixContaminatedUrls - clear wrong URLs (e.g. ideahelix) from jobs where company differs
    if (action === 'fixContaminatedUrls') {
      var badDomain = body.badDomain || 'ideahelix';
      var batchLimit = Math.min(body.batchSize || 200, 500);
      var escBad = badDomain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      var badRe = new RegExp(escBad, 'i');
      // Find jobs where URL contains badDomain but company name does NOT
      var contaminated = await col.find({
        $or: [
          { companyUrl: { $regex: escBad, $options: 'i' } },
          { companyLinkedin: { $regex: escBad, $options: 'i' } }
        ],
        company: { $not: { $regex: escBad, $options: 'i' } }
      }).limit(batchLimit).toArray();

      var totalRemaining = await col.countDocuments({
        $or: [
          { companyUrl: { $regex: escBad, $options: 'i' } },
          { companyLinkedin: { $regex: escBad, $options: 'i' } }
        ],
        company: { $not: { $regex: escBad, $options: 'i' } }
      });

      // Use bulkWrite for speed
      var ops = [];
      contaminated.forEach(function(j) {
        var upd = {};
        if (j.companyUrl && badRe.test(j.companyUrl)) upd.companyUrl = '';
        if (j.companyLinkedin && badRe.test(j.companyLinkedin)) upd.companyLinkedin = '';
        if (Object.keys(upd).length) ops.push({ updateOne: { filter: { _id: j._id }, update: { $set: upd } } });
      });
      if (ops.length) await col.bulkWrite(ops);

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ cleared: ops.length, totalRemaining: totalRemaining - ops.length }) };
    }

    // ACTION: tagScrapeFailed - mark contacts that LinkedIn scraper couldn't resolve
    if (action === 'tagScrapeFailed') {
      var contactIds = body.contactIds || [];
      if (!contactIds.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ tagged: 0 }) };
      var ObjectId = require('mongodb').ObjectId;
      var contactsCol = db.collection('contacts');
      var oids = contactIds.map(function(id) { try { return new ObjectId(id); } catch (e) { return null; } }).filter(Boolean);
      var result = await contactsCol.updateMany({ _id: { $in: oids } }, { $set: { scrapeFailed: true } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ tagged: result.modifiedCount }) };
    }

    // ACTION: getContactsForLinkedinScrape - get orphaned contacts with LinkedIn but no email
    if (action === 'getContactsForLinkedinScrape') {
      var wrongCompany = body.wrongCompany || 'ideaHelix';
      var batchSize = Math.min(body.batchSize || 10, 25);
      var contactsCol = db.collection('contacts');
      var escWrong = '^' + wrongCompany.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$';
      var contacts = await contactsCol.find({
        company: { $regex: escWrong, $options: 'i' },
        linkedin: { $nin: [null, '', 'N/A'] },
        scrapeFailed: { $ne: true }
      }).limit(batchSize).project({ _id: 1, name: 1, linkedin: 1 }).toArray();
      var totalRemaining = await contactsCol.countDocuments({
        company: { $regex: escWrong, $options: 'i' },
        linkedin: { $nin: [null, '', 'N/A'] },
        scrapeFailed: { $ne: true }
      });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ contacts: contacts, totalRemaining: totalRemaining }) };
    }

    // ACTION: getOrphanedContacts - get contacts with wrong company
    if (action === 'getOrphanedContacts') {
      var wrongCompany = body.wrongCompany || 'ideaHelix';
      var contactsCol = db.collection('contacts');
      var escWrong = '^' + wrongCompany.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$';
      var totalRemaining = await contactsCol.countDocuments({
        company: { $regex: escWrong, $options: 'i' }
      });
      var withEmail = await contactsCol.countDocuments({
        company: { $regex: escWrong, $options: 'i' },
        email: { $nin: [null, '', 'N/A'] }
      });
      var noEmailWithLinkedin = await contactsCol.countDocuments({
        company: { $regex: escWrong, $options: 'i' },
        email: { $in: [null, '', 'N/A'] },
        linkedin: { $nin: [null, '', 'N/A'] }
      });
      var noEmailNoLinkedin = await contactsCol.countDocuments({
        company: { $regex: escWrong, $options: 'i' },
        email: { $in: [null, '', 'N/A'] },
        linkedin: { $in: [null, '', 'N/A'] }
      });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        totalRemaining: totalRemaining, withEmail: withEmail,
        noEmailWithLinkedin: noEmailWithLinkedin, noEmailNoLinkedin: noEmailNoLinkedin
      })};
    }

    // ACTION: fixOrphanedByEmail - match contacts to companies via email domain
    if (action === 'fixOrphanedByEmail') {
      // Helper: turn a domain prefix into a presentable company name
      // "akkodis" → "Akkodis", "apexsystems" → "Apex Systems", "boozallen" → "Booz Allen"
      function prettifyDomain(prefix) {
        if (!prefix) return '';
        var s = prefix.replace(/[^a-z0-9]/gi, '');
        // Common company-name word boundaries to split on
        var words = ['systems', 'solutions', 'technologies', 'technology', 'consulting', 'consultants',
          'services', 'group', 'global', 'partners', 'staffing', 'recruiting', 'recruitment', 'software',
          'security', 'cyber', 'tech', 'labs', 'digital', 'data', 'health', 'capital', 'financial',
          'allen', 'systems', 'networks', 'network', 'corp', 'inc', 'llc', 'international', 'worldwide'];
        var lower = s.toLowerCase();
        // Try to split off a trailing known word
        for (var wi = 0; wi < words.length; wi++) {
          var w = words[wi];
          if (lower.length > w.length && lower.slice(-w.length) === w) {
            var head = lower.slice(0, lower.length - w.length);
            if (head.length >= 2) {
              return cap(head) + ' ' + cap(w);
            }
          }
        }
        return cap(lower);
      }
      function cap(str) { return str.charAt(0).toUpperCase() + str.slice(1); }

      var wrongCompany = body.wrongCompany || 'ideaHelix';
      var batchSize = Math.min(body.batchSize || 50, 100);
      var contactsCol = db.collection('contacts');
      var escapedWrong = wrongCompany.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

      // Get contacts with emails
      var contacts = await contactsCol.find({
        company: { $regex: '^' + escapedWrong + '$', $options: 'i' },
        email: { $nin: [null, '', 'N/A'] }
      }).limit(batchSize).toArray();

      if (!contacts.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ fixed: 0, noEmail: 0, message: 'No contacts with emails found' }) };

      // Extract unique email domains
      var domainMap = {};
      contacts.forEach(function(c) {
        var email = (c.email || '').toLowerCase();
        var atIdx = email.indexOf('@');
        if (atIdx > 0) {
          var domain = email.slice(atIdx + 1).trim();
          if (domain && domain.indexOf('.') > 0) {
            if (!domainMap[domain]) domainMap[domain] = [];
            domainMap[domain].push(c._id);
          }
        }
      });

      // For each domain, find matching company in jobs collection
      var domains = Object.keys(domainMap);
      var fixed = 0;
      var companiesFound = {};
      var unmatchedDomains = [];

      // Build company lookup map from jobs (strip spaces for fuzzy matching)
      var allCompanyNames = await col.distinct('company');
      var companyMap = {};
      allCompanyNames.forEach(function(c) {
        if (c && c.trim()) {
          var key = c.toLowerCase().replace(/[\s\-_\.,']+/g, '');
          if (!companyMap[key]) companyMap[key] = c; // keep first occurrence
        }
      });

      for (var di = 0; di < domains.length; di++) {
        var domain = domains[di];
        // Skip generic email providers
        if (/^(gmail|yahoo|hotmail|outlook|aol|icloud|protonmail|mail|live|msn|ymail)\./i.test(domain)) continue;

        var domainPrefix = domain.split('.')[0].toLowerCase();

        // Match 1: exact match (stripped) — "apexsystems" matches "Apex Systems"
        var companyName = companyMap[domainPrefix] || '';

        // Match 2: try domain prefix as substring of company name (min 4 chars to avoid false matches)
        if (!companyName && domainPrefix.length >= 4) {
          var keys = Object.keys(companyMap);
          // First pass: company name STARTS WITH domain prefix (most reliable)
          for (var ki = 0; ki < keys.length; ki++) {
            if (keys[ki].indexOf(domainPrefix) === 0) {
              companyName = companyMap[keys[ki]];
              break;
            }
          }
          // Second pass: domain prefix appears anywhere in company name
          if (!companyName) {
            for (var kj = 0; kj < keys.length; kj++) {
              if (keys[kj].indexOf(domainPrefix) > -1) {
                companyName = companyMap[keys[kj]];
                break;
              }
            }
          }
        }

        // Match 3: try companyUrl or companyLinkedin in jobs
        if (!companyName) {
          var job = await col.findOne({
            $or: [
              { companyUrl: { $regex: domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' } },
              { companyLinkedin: { $regex: domainPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' } }
            ],
            company: { $nin: [null, ''] }
          });
          if (job && job.company) companyName = job.company;
        }

        // Match 4: derive from domain itself (their true employer — agency or end client)
        if (!companyName) {
          companyName = prettifyDomain(domainPrefix);
        }

        if (!companyName) { unmatchedDomains.push(domain); continue; } // no match

        // Update all contacts with this domain (contactIds already ObjectIds from toArray)
        var contactIds = domainMap[domain];
        await contactsCol.updateMany({ _id: { $in: contactIds } }, { $set: { company: companyName } });
        fixed += contactIds.length;
        companiesFound[companyName] = (companiesFound[companyName] || 0) + contactIds.length;
      }

      var totalRemaining = await contactsCol.countDocuments({
        company: { $regex: '^' + escapedWrong + '$', $options: 'i' }
      });

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        fixed: fixed, totalRemaining: totalRemaining, companiesFound: companiesFound,
        domainsProcessed: domains.length,
        unmatchedDomains: unmatchedDomains.slice(0, 15),
        sampleCompanyKeys: Object.keys(companyMap).slice(0, 10)
      })};
    }

    // ACTION: bulkUpdateContactCompanies - update company name for multiple contacts by ID
    if (action === 'bulkUpdateContactCompanies') {
      var updates = body.updates || [];
      if (!updates.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: 0 }) };
      var ObjectId = require('mongodb').ObjectId;
      var contactsCol = db.collection('contacts');
      var updated = 0;
      for (var ui = 0; ui < updates.length; ui++) {
        var u = updates[ui];
        if (u.contactId && u.newCompany && u.newCompany.trim()) {
          await contactsCol.updateOne({ _id: new ObjectId(u.contactId) }, { $set: { company: u.newCompany.trim() } });
          updated++;
        }
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: updated }) };
    }

    // ACTION: fixExcessContacts - cap contacts at N per company (default 20)
    if (action === 'fixExcessContacts') {
      var maxPerCompany = body.maxPerCompany || 20;
      var contactsCol = db.collection('contacts');
      // Find companies with more than maxPerCompany contacts
      var companies = await contactsCol.aggregate([
        { $group: { _id: '$company', count: { $sum: 1 } } },
        { $match: { count: { $gt: maxPerCompany } } }
      ]).toArray();
      var totalDeleted = 0;
      for (var ci = 0; ci < companies.length; ci++) {
        var comp = companies[ci]._id;
        var excess = companies[ci].count - maxPerCompany;
        // Keep the first N (oldest), delete the rest
        var toKeep = await contactsCol.find({ company: comp }).sort({ _id: 1 }).limit(maxPerCompany).project({ _id: 1 }).toArray();
        var keepIds = toKeep.map(function(c) { return c._id; });
        var delResult = await contactsCol.deleteMany({ company: comp, _id: { $nin: keepIds } });
        totalDeleted += delResult.deletedCount;
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companiesFixed: companies.length, totalDeleted: totalDeleted }) };
    }

    // ACTION: getSettings - fetch settings from MongoDB
    if (action === 'getSettings') {
      var settingsCol = db.collection('settings');
      var scope = body.scope || 'global';
      var userId = body.userId || 'default';
      var query = scope === 'global' ? { scope: 'global' } : { scope: 'user', userId: userId };
      var doc = await settingsCol.findOne(query);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ settings: doc ? doc.settings : null }) };
    }

    // ACTION: saveSettings - save settings to MongoDB
    if (action === 'saveSettings') {
      var settingsCol2 = db.collection('settings');
      var scope2 = body.scope || 'global';
      var userId2 = body.userId || 'default';
      // Role check: only super_admin can save global settings
      if (scope2 === 'global' && authUser) {
        var reqUser = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser || reqUser.role !== 'super_admin') {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Only Super Admin can modify global settings' }) };
        }
      }
      var filter2 = scope2 === 'global' ? { scope: 'global' } : { scope: 'user', userId: userId2 };
      await settingsCol2.updateOne(filter2, {
        $set: { scope: scope2, userId: scope2 === 'user' ? userId2 : null, settings: body.settings, updatedAt: new Date() },
        $setOnInsert: { createdAt: new Date() }
      }, { upsert: true });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: true }) };
    }

    // ACTION: updateUserPreferences - save preferences to users collection
    if (action === 'updateUserPreferences') {
      var email = body.email;
      if (!email) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Email required' }) };
      // Users can only update their own preferences
      if (authUser && authUser.email !== email) {
        var reqUser2 = await db.collection('users').findOne({ email: authUser.email });
        if (!reqUser2 || (reqUser2.role !== 'super_admin' && reqUser2.role !== 'admin')) {
          return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Cannot update other user preferences' }) };
        }
      }
      await db.collection('users').updateOne({ email: email }, { $set: { preferences: body.preferences, updatedAt: new Date() } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: true }) };
    }

    // Get single job by ID (for View from dashboard)
    // ---- #436: job assignment + comment history ----
    // Managers+ assign a job to any user who can drive it; anyone active can comment.
    // Comments persist on the job as history; assignments also log a system comment.
    async function findJobDoc(jobId) {
      var OID = require('mongodb').ObjectId;
      var j = null;
      try { j = await col.findOne({ _id: new OID(jobId) }); } catch (e) {}
      if (!j) { try { j = await col.findOne({ jobId: jobId }); } catch (e) {} }
      return j;
    }
    // ---- #604: My Work — jobs assigned to me (admins/super-admins may view any owner or everyone) ----
    if (action === 'myWork') {
      var isAdminMW = (authRole === 'super_admin' || authRole === 'admin');
      var mwOwner = String(body.owner || '').trim();          // '' = me, '*' = everyone (admin only)
      var mwQ = { status: { $ne: 'archived' } };
      if (isAdminMW && mwOwner === '*') mwQ['assignedTo.email'] = { $exists: true, $ne: '' };
      else { var mwEmail = (isAdminMW && mwOwner) ? mwOwner : authUser.email; mwQ['assignedTo.email'] = new RegExp('^' + mwEmail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i'); }
      var mwJobs = await col.find(mwQ).project({ title: 1, titleClean: 1, company: 1, location: 1, detectedCountry: 1, jobType: 1, engagementModel: 1, offshoreOk: 1, status: 1, statusUpdatedAt: 1,
        assignedTo: 1, nextAction: 1, lastActivityAt: 1, datePosted: 1, dateScanned: 1, candidateProfiles: 1, comments: { $slice: -1 }, outreachClient: 1, salary: 1, jobId: 1 }).sort({ 'assignedTo.assignedAt': -1 }).limit(300).toArray();
      var STAGES = ['Shortlisted', 'Contacted', 'Screening', 'Submitted', 'Client Interview', 'Selected', 'Contracted', 'Rejected'];  // #648
      // #606: candidate names for the list view (one lookup for all jobs)
      var mwSids = {}; mwJobs.forEach(function (j) { (j.candidateProfiles || []).forEach(function (c) { if (c.sourceId) mwSids[String(c.sourceId)] = 1; }); });
      var mwNames = {};
      try { (await db.collection('consultant_profiles').find({ sourceId: { $in: Object.keys(mwSids) } }).project({ sourceId: 1, name: 1 }).toArray()).forEach(function (p) { mwNames[String(p.sourceId)] = p.name || ''; }); } catch (e) {}
      var STAGE_ORDER = { 'Contracted': 0, 'Selected': 1, 'Client Interview': 2, 'Submitted': 3, 'Screening': 4, 'Contacted': 5, 'Shortlisted': 6, 'Rejected': 7 };
      var rows = mwJobs.map(function (j) {
        var cps = j.candidateProfiles || [], stg = {}; STAGES.forEach(function (s) { stg[s] = 0; });
        var lastCand = 0, candList = [];
        cps.forEach(function (c) { var s = c.stage || 'Shortlisted'; stg[s] = (stg[s] || 0) + 1; var t = new Date(c.stageAt || c.addedAt || 0).getTime(); if (t > lastCand) lastCand = t; candList.push({ name: mwNames[String(c.sourceId)] || String(c.sourceId || ''), stage: s, overall: c.overall || 0 }); });
        candList.sort(function (a, b) { return (STAGE_ORDER[a.stage] - STAGE_ORDER[b.stage]) || (b.overall - a.overall); });
        var lastC = (j.comments && j.comments.length) ? new Date(j.comments[j.comments.length - 1].createdAt || 0).getTime() : 0;
        var cands = [j.lastActivityAt, j.statusUpdatedAt, j.assignedTo && j.assignedTo.assignedAt, j.outreachClient && j.outreachClient.at, lastCand, lastC].map(function (x) { return x ? new Date(x).getTime() : 0; });
        var last = Math.max.apply(null, cands);
        return { _id: String(j._id), jobId: j.jobId || '', title: j.titleClean || j.title || '', company: j.company || '', location: j.location || j.detectedCountry || '', jobType: j.jobType || '',
          engagementModel: j.engagementModel || '', offshoreOk: j.offshoreOk || '', status: j.status || 'new', salary: j.salary || '', datePosted: j.datePosted || j.dateScanned || null,
          owner: j.assignedTo || null, nextAction: j.nextAction || null, stages: stg, candidates: cps.length, candList: candList, lastActivityAt: last ? new Date(last) : null };
      });
      var workload = null;
      if (isAdminMW) {
        var wl = {}; var now = Date.now();
        (await col.find({ status: { $ne: 'archived' }, 'assignedTo.email': { $exists: true, $ne: '' } }).project({ assignedTo: 1, nextAction: 1 }).toArray()).forEach(function (j) {
          var k = (j.assignedTo.email || '').toLowerCase(); wl[k] = wl[k] || { email: j.assignedTo.email, name: j.assignedTo.name || '', jobs: 0, overdue: 0 }; wl[k].jobs++;
          if (j.nextAction && j.nextAction.dueAt && new Date(j.nextAction.dueAt).getTime() < now) wl[k].overdue++;
        });
        workload = Object.keys(wl).map(function (k) { return wl[k]; }).sort(function (a, b) { return b.jobs - a.jobs; });
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ jobs: rows, workload: workload, isAdmin: isAdminMW, me: authUser.email }) };
    }
    if (action === 'setNextAction') {
      var naDoc = await findJobDoc(body.jobId);
      if (!naDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var isOwnerNA = naDoc.assignedTo && String(naDoc.assignedTo.email || '').toLowerCase() === String(authUser.email).toLowerCase();
      if (!isOwnerNA && ['super_admin', 'admin', 'manager'].indexOf(authRole) < 0) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Only the owner or a manager can set the next action' }) };
      var naText = String(body.text || '').trim().slice(0, 300);
      var naDue = body.dueAt ? new Date(body.dueAt) : null;
      var naSet = naText ? { nextAction: { text: naText, dueAt: (naDue && !isNaN(naDue.getTime())) ? naDue : null, setBy: authUser.email, setAt: new Date() }, lastActivityAt: new Date() } : { lastActivityAt: new Date() };
      var naUpd = naText ? { $set: naSet, $push: { comments: { text: 'Next action: ' + naText + (naSet.nextAction.dueAt ? ' (due ' + naSet.nextAction.dueAt.toISOString().slice(0, 10) + ')' : ''), author: authUser.email, system: true, createdAt: new Date() } } }
                        : { $set: naSet, $unset: { nextAction: '' }, $push: { comments: { text: 'Next action cleared', author: authUser.email, system: true, createdAt: new Date() } } };
      await col.updateOne({ _id: naDoc._id }, naUpd);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ ok: true, nextAction: naSet.nextAction || null }) };
    }
    if (action === 'listAssignees') {
      var aUsers = await db.collection('users').find({ active: { $ne: false } })
        .project({ email: 1, name: 1, role: 1 }).sort({ name: 1, email: 1 }).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        users: aUsers.map(function (u) { return { email: u.email, name: u.name || '', role: u.role || '' }; })
      }) };
    }
    if (action === 'assignJob') {
      var ajDoc = await findJobDoc(body.jobId);
      if (!ajDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var assigneeEmail = String(body.assigneeEmail || '').trim();
      if (!assigneeEmail) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'assigneeEmail required' }) };
      var aUser = await db.collection('users').findOne({ email: new RegExp('^' + assigneeEmail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i') });
      if (!aUser) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'No such user: ' + assigneeEmail }) };
      // #728: already assigned to this person - nothing to do, and no second "Assigned to" entry in the history
      if (ajDoc.assignedTo && String(ajDoc.assignedTo.email || '').toLowerCase() === String(aUser.email || '').toLowerCase())
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ assigned: true, unchanged: true, assignedTo: ajDoc.assignedTo }) };
      var prevAj = ajDoc.assignedTo && (ajDoc.assignedTo.name || ajDoc.assignedTo.email);
      var assignment = { email: aUser.email, name: aUser.name || '', role: aUser.role || '',
        assignedBy: authUser.email, assignedAt: new Date() };
      await col.updateOne({ _id: ajDoc._id }, {
        $set: { assignedTo: assignment },
        $push: { comments: { text: (prevAj ? 'Reassigned from ' + prevAj + ' to ' : 'Assigned to ') + (aUser.name || aUser.email) + ' (' + (aUser.role || 'user') + ')',
          author: authUser.email, system: true, createdAt: new Date() } }
      });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ assigned: true, assignedTo: assignment }) };
    }
    if (action === 'unassignJob') {
      var ujDoc = await findJobDoc(body.jobId);
      if (!ujDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var prev = ujDoc.assignedTo && (ujDoc.assignedTo.name || ujDoc.assignedTo.email) || 'unassigned';
      await col.updateOne({ _id: ujDoc._id }, {
        $unset: { assignedTo: '' },
        $push: { comments: { text: 'Unassigned (was ' + prev + ')', author: authUser.email, system: true, createdAt: new Date() } }
      });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ unassigned: true }) };
    }
    if (action === 'addJobComment') {
      var cjDoc = await findJobDoc(body.jobId);
      if (!cjDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var ctext = String(body.text || '').trim().slice(0, 2000);
      if (!ctext) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Comment text required' }) };
      var comment = { text: ctext, author: authUser.email, createdAt: new Date() };
      await col.updateOne({ _id: cjDoc._id }, { $push: { comments: comment } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ added: true, comment: comment }) };
    }
    // ---- #700: client outreach tracking - who was contacted for which job, by which channel, with which
    // candidate, whether they replied, and when the next follow-up is due. Stored on the job as outreach[].
    // Sequence: first message, follow-up after OUT_GAP_DAYS[0] days, last message OUT_GAP_DAYS[1] days after that.
    var OUT_GAP_DAYS = [3, 4], OUT_STATUSES = ['sent', 'replied', 'not_interested', 'bounced', 'closed'];
    function outNextDue(touchCount, from) { var g = OUT_GAP_DAYS[touchCount - 1]; return g ? new Date(new Date(from).getTime() + g * 86400000) : null; }
    if (action === 'getOutreach') {
      var goDoc = await findJobDoc(body.jobId);
      if (!goDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ outreach: goDoc.outreach || [], maxTouches: OUT_GAP_DAYS.length + 1 }) };
    }
    // #705: keep the text of each message with its log entry (subject + plain text)
    var outMsg = function (b) { var m = {}; var sj = String(b.subject || '').trim().slice(0, 300), tx = String(b.message || '').trim().slice(0, 8000); if (sj) m.subject = sj; if (tx) m.message = tx; if (b.to) m.to = String(b.to).trim().slice(0, 400); if (b.cc) m.cc = String(b.cc).trim().slice(0, 400); return m; };
    if (action === 'logOutreach') {
      var loDoc = await findJobDoc(body.jobId);
      if (!loDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var loName = String(body.contactName || '').trim().slice(0, 120);
      if (!loName) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Contact name required' }) };
      var loChan = /^(LinkedIn|Email|Phone|Other)$/.test(body.channel) ? body.channel : 'LinkedIn';
      var loAt = body.sentAt ? new Date(body.sentAt) : new Date(); if (isNaN(loAt.getTime())) loAt = new Date();
      var loDup = (loDoc.outreach || []).some(function (o) { return String(o.contactName || '').toLowerCase() === loName.toLowerCase() && o.status === 'sent'; });
      if (loDup) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: loName + ' already has an open outreach on this job - log a follow-up on that row instead' }) };
      var loEntry = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), contactName: loName, contactTitle: String(body.contactTitle || '').slice(0, 120), contactEmail: /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/.test(String(body.contactEmail || '').trim()) ? String(body.contactEmail).trim().slice(0, 160) : '',
        channel: loChan, candidate: String(body.candidate || '').trim().slice(0, 120), note: String(body.note || '').trim().slice(0, 500), status: 'sent',
        touches: [Object.assign({ at: loAt, by: authUser.email, channel: loChan }, outMsg(body))], nextDue: outNextDue(1, loAt), createdAt: new Date(), createdBy: authUser.email };
      var loSet = { lastActivityAt: new Date() };
      if (!loDoc.status || loDoc.status === 'new' || loDoc.status === 'reviewed') { loSet.status = 'contacted'; loSet.statusUpdatedAt = new Date(); }
      await col.updateOne({ _id: loDoc._id }, { $push: { outreach: loEntry }, $set: loSet });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ logged: true, entry: loEntry }) };
    }
    if (action === 'updateOutreach') {
      var uoDoc = await findJobDoc(body.jobId);
      if (!uoDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var uoE = (uoDoc.outreach || []).filter(function (o) { return o.id === body.id; })[0];
      if (!uoE) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Outreach entry not found' }) };
      var uoOp = String(body.op || '');
      if (uoOp === 'delete') {
        await col.updateOne({ _id: uoDoc._id }, { $pull: { outreach: { id: uoE.id } } });
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ deleted: true }) };
      }
      if (uoOp === 'followup') {
        if (uoE.status !== 'sent') return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'This outreach is no longer open' }) };
        if ((uoE.touches || []).length >= OUT_GAP_DAYS.length + 1) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'All ' + (OUT_GAP_DAYS.length + 1) + ' messages of the sequence are already logged' }) };
        var uoChan = /^(LinkedIn|Email|Phone|Other)$/.test(body.channel) ? body.channel : uoE.channel;
        uoE.touches = (uoE.touches || []).concat([Object.assign({ at: new Date(), by: authUser.email, channel: uoChan }, outMsg(body))]);
        uoE.nextDue = outNextDue(uoE.touches.length, new Date());
      } else if (uoOp === 'reopen') {
        uoE.status = 'sent'; uoE.nextDue = outNextDue((uoE.touches || []).length, new Date()); delete uoE.repliedAt;
      } else if (OUT_STATUSES.indexOf(uoOp) > 0) {
        uoE.status = uoOp; uoE.nextDue = null; uoE.closedAt = new Date(); if (uoOp === 'replied') uoE.repliedAt = new Date();
      } else return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Unknown operation' }) };
      if (body.note != null) uoE.note = String(body.note).trim().slice(0, 500);
      await col.updateOne({ _id: uoDoc._id, 'outreach.id': uoE.id }, { $set: { 'outreach.$': uoE, lastActivityAt: new Date() } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ updated: true, entry: uoE }) };
    }
    if (action === 'outreachBoard') {
      var obJobs = await col.find({ 'outreach.0': { $exists: true } }).project({ title: 1, titleClean: 1, company: 1, detectedCountry: 1, outreach: 1 }).limit(3000).toArray();
      var obNow = new Date(), obEnd = new Date(obNow); obEnd.setUTCHours(23, 59, 59, 999);
      var obDayStart = body.dayStart ? new Date(body.dayStart) : new Date(obNow.getTime() - (obNow.getTime() % 86400000));
      var obT = { contacts: 0, messages: 0, replied: 0, notInterested: 0, bounced: 0, open: 0, finished: 0, today: 0, last7: 0 }, obDue = [], obReplies = [];
      obJobs.forEach(function (j) {
        (j.outreach || []).forEach(function (o) {
          var t = o.touches || [], first = t[0] ? new Date(t[0].at) : null, last = t.length ? new Date(t[t.length - 1].at) : null;
          obT.contacts++; obT.messages += t.length;
          if (first && first >= obDayStart) obT.today++;
          if (first && obNow - first < 7 * 86400000) obT.last7++;
          var row = { jobId: String(j._id), title: j.titleClean || j.title || '', company: j.company || '', country: j.detectedCountry || '', id: o.id, contactName: o.contactName, contactTitle: o.contactTitle || '', contactEmail: o.contactEmail || '', channel: o.channel, candidate: o.candidate || '', touches: t.length, lastAt: last, nextDue: o.nextDue || null, by: o.createdBy || '', note: o.note || '' };
          if (o.status === 'replied') { obT.replied++; row.repliedAt = o.repliedAt || null; obReplies.push(row); }
          else if (o.status === 'not_interested') obT.notInterested++;
          else if (o.status === 'bounced') obT.bounced++;
          else if (o.status === 'sent') { if (o.nextDue) { obT.open++; if (new Date(o.nextDue) <= obEnd) obDue.push(row); } else obT.finished++; }
        });
      });
      obDue.sort(function (a, b) { return new Date(a.nextDue) - new Date(b.nextDue); });
      obReplies.sort(function (a, b) { return new Date(b.repliedAt || 0) - new Date(a.repliedAt || 0); });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ totals: obT, due: obDue.slice(0, 200), replies: obReplies.slice(0, 20), maxTouches: OUT_GAP_DAYS.length + 1 }) };
    }

    if (action === 'getJobActivity') {
      var gaDoc = await findJobDoc(body.jobId);
      if (!gaDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        assignedTo: gaDoc.assignedTo || null,
        comments: (gaDoc.comments || []).slice(-100)
      }) };
    }

    if (action === 'getJob') {
      var { ObjectId } = require('mongodb');
      var wantId = body.id || body.jobId || '';
      var job = null;
      try { job = await col.findOne({ _id: new ObjectId(wantId) }); } catch (e) {}
      if (!job) { try { job = await col.findOne({ jobId: wantId }); } catch (e) {} }
      if (job && !(authRole === 'admin' || authRole === 'super_admin')) delete job.margin;   // #675
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ job: job }) };
    }

    // Get latest 100 contract jobs
    // ---- #592: classify engagement model (C2C / W2 / direct-hire) for jobs saved before the classifier existed ----
    // ---- #694/#695: re-check saved jobs against the corrected rules, from stored text only (no AI call) ----
    // (a) "offshore OK" that rested only on "nearshore" becomes offshore-unknown; (b) short tool names that occur
    // only inside other words ("Scala" in "escalation", "GRE" in "progress") are removed. Paged: call again with
    // the returned `after` until done is true. Changed jobs get a new requirement fingerprint, so saved matches
    // show as stale and are re-scored on the next match run.
    if (action === 'recheckJobFacts') {
      var rcEng = require('./engagement');
      var rcQ = {};
      if (body.after) { try { rcQ._id = { $gt: new (require('mongodb').ObjectId)(String(body.after)) }; } catch (e) {} }
      if (body.jobId) {   // #701: single job (Enrich Job)
        rcQ = { jobId: String(body.jobId) };
        if (/^[0-9a-f]{24}$/i.test(String(body.jobId))) { try { rcQ = { $or: [{ jobId: String(body.jobId) }, { _id: new (require('mongodb').ObjectId)(String(body.jobId)) }] }; } catch (e) {} }
      }
      var rcJobs = await col.find(rcQ).sort({ _id: 1 }).limit(300).project({ title: 1, description: 1, tools: 1, offshoreOk: 1, workMode: 1, engagementModel: 1, engagementEvidence: 1, engagementDetail: 1, detectedCountry: 1, location: 1, vendorClosed: 1, contractToHire: 1, posterFullName: 1, posterEmail: 1, contact: 1, salary: 1 }).toArray();
      var rcOps = [], rcOff = 0, rcUsOnly = 0, rcClosed = 0, rcTools = 0, rcPoster = 0, rcRate = 0, rcC2h = 0, rcSamples = [], rcSetOne = null;
      rcJobs.forEach(function (j) {
        var setR = {};
        try {   // #694 nearshore, #697 country-limited postings, #696 closed to third-party firms
          var rr = rcEng.recheckSavedJob(j);
          if (rr.set) Object.assign(setR, rr.set);
          if (rr.tags.indexOf('nearshore') >= 0) rcOff++;
          if (rr.tags.indexOf('usOnly') >= 0) rcUsOnly++;
          if (rr.tags.indexOf('closed') >= 0) rcClosed++;
          if (rr.tags.indexOf('c2h') >= 0) rcC2h++;
        } catch (e) {}
        if (j.tools && j.tools !== 'See details') {
          var rcText = String(j.title || '') + ' \n ' + String(j.description || '').replace(/<[^>]+>/g, ' ');
          var rcList = String(j.tools).split(/,\s*/).filter(Boolean), rcDropped = [];
          var rcKeep = rcList.filter(function (t) {
            if (t.length > 5 || !/^[A-Za-z]+$/.test(t)) return true;
            var anyRx = new RegExp(t, 'i'), aloneRx = new RegExp('(^|[^A-Za-z])' + t + 's?([^A-Za-z]|$)', 'i');
            if (anyRx.test(rcText) && !aloneRx.test(rcText)) { rcDropped.push(t); return false; }   // present only inside other words
            return true;
          });
          if (rcDropped.length) { setR.tools = rcKeep.join(', ') || 'See details'; rcTools++; if (rcSamples.length < 5) rcSamples.push((j.title || '').slice(0, 50) + ': removed ' + rcDropped.join(', ')); }
        }
        try {   // #701: poster and rate stated only in the description text
          var pf = rcEng.extractPostingFacts(j.description);
          var hasPoster = j.posterFullName && String(j.posterFullName).trim();
          if (!hasPoster && pf.posterName) { setR.posterFullName = pf.posterName; if (!j.contact || /^(n\/a|see details|not specified)?$/i.test(String(j.contact).trim())) setR.contact = pf.posterName; rcPoster++; }
          if (pf.posterEmail && !j.posterEmail && (!hasPoster || String(j.posterFullName).trim().toLowerCase() === pf.posterName.toLowerCase())) setR.posterEmail = pf.posterEmail;
          if (pf.rate && (!j.salary || /^(not disclosed|n\/a|see details|not specified)?$/i.test(String(j.salary).trim()))) { setR.salary = pf.rate; rcRate++; }
        } catch (e) {}
        if (Object.keys(setR).length) rcOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: setR } } });
        if (body.jobId) rcSetOne = setR;
      });
      if (rcOps.length && !body.dryRun) await col.bulkWrite(rcOps, { ordered: false });
      var rcLast = rcJobs.length ? String(rcJobs[rcJobs.length - 1]._id) : null;
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ scanned: rcJobs.length, offshoreChanged: rcOff, usOnlyMarked: rcUsOnly, closedMarked: rcClosed, toolsCleaned: rcTools, postersFound: rcPoster, ratesFound: rcRate, c2hMarked: rcC2h, set: body.jobId ? (rcSetOne || {}) : undefined, samples: rcSamples, after: rcLast, done: !!body.jobId || rcJobs.length < 300, dryRun: !!body.dryRun }) };
    }

    if (action === 'classifyEngagementBackfill') {
      var bfQ = body.force ? {} : { engagementModel: { $exists: false } };
      var bfJobs = await col.find(bfQ).sort({ _id: 1 }).skip(body.force ? (parseInt(body.skip) || 0) : 0).project({ title: 1, description: 1, jobType: 1, salary: 1, eligibility: 1, contractDuration: 1, source: 1, companyType: 1, detectedCountry: 1, location: 1 }).limit(400).toArray();
      var engMod = require('./engagement');
      var bfOps = bfJobs.map(function (j) {
        var e = classifyEngagement(j);
        var setB = { engagementModel: e.model, offshoreOk: e.offshoreOk, engagementEvidence: e.evidence };
        // #616: job-board location is only a country/"Remote" but the JD names the city -> use the JD's city
        try { if (engMod.isBareLocation(j.location)) { var jl = engMod.extractJdLocation(j.description); if (jl) { setB.location = jl + (j.detectedCountry && jl.toLowerCase().indexOf(j.detectedCountry.toLowerCase()) < 0 ? ', ' + j.detectedCountry : ''); setB.locationOrig = j.location || ''; } } } catch (e2) {}
        return { updateOne: { filter: { _id: j._id }, update: { $set: setB } } };
      });
      if (bfOps.length) await col.bulkWrite(bfOps, { ordered: false });
      var bfLeft = body.force ? 0 : await col.countDocuments({ engagementModel: { $exists: false } });
      var bfTally = {}; bfJobs.forEach(function (j) { var m = classifyEngagement(j).model; bfTally[m] = (bfTally[m] || 0) + 1; });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ classified: bfOps.length, remaining: bfLeft, tally: bfTally }) };
    }

    // ---- #636: AI engagement classification (Haiku, one call per job, 20 per request in parallel) ----
    // body.jobIds: classify exactly these (after a harvest / manual add); otherwise pick jobs in the last
    // body.days (default 90) that have no AI verdict yet (or all of them with body.force), newest first.
    if (action === 'classifyEngagementAI') {
      var engAI = require('./engagement');
      if (!process.env.ANTHROPIC_API_KEY) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI key not configured' }) };
      var aiLimit = Math.min(parseInt(body.limit) || 20, 25);
      var aiDays = Math.min(parseInt(body.days) || 90, 3650);
      var aiSince = new Date(Date.now() - aiDays * 86400000);
      var aiQ;
      if (Array.isArray(body.jobIds) && body.jobIds.length) {
        var OIDa = require('mongodb').ObjectId, aiOids = [];
        body.jobIds.forEach(function (k) { try { aiOids.push(new OIDa(String(k))); } catch (e) {} });
        aiQ = { $or: [{ _id: { $in: aiOids } }, { jobId: { $in: body.jobIds.map(String) } }] };
        if (!body.force) aiQ.engagementAI = { $ne: true };
      } else {
        aiQ = { $or: [{ datePosted: { $gte: aiSince } }, { dateScanned: { $gte: aiSince } }] };
        if (!body.force) { aiQ.engagementAI = { $ne: true }; aiQ.$nor = [{ engagementAIFailedAt: { $gte: new Date(Date.now() - 3600000) } }]; }   // #636b: a failed job is retried after an hour, not in the same run
        if (body.contractOnly !== false) aiQ.$and = [{ $or: [{ jobType: { $regex: 'contract', $options: 'i' } }, { contractDuration: { $exists: true, $nin: [null, ''] } }, { source: 'Manual' }] }];
      }
      var aiJobs = await col.find(aiQ).sort({ datePosted: -1, dateScanned: -1 }).skip(body.force && !(Array.isArray(body.jobIds) && body.jobIds.length) ? (parseInt(body.skip) || 0) : 0)
        .project({ title: 1, company: 1, companyType: 1, description: 1, jobType: 1, salary: 1, contractDuration: 1, source: 1, detectedCountry: 1, location: 1, remote: 1, workType: 1 })
        .limit(aiLimit).toArray();
      // #636b: bounded concurrency (8) so a burst of 20 doesn't trip the API rate limit; errors collected for the response
      var aiErrors = [], aiResults = new Array(aiJobs.length), aiNext = 0;
      async function aiWorker() { while (aiNext < aiJobs.length) { var ix = aiNext++; try { aiResults[ix] = await engAI.classifyEngagementAI(aiJobs[ix], { errors: aiErrors }); } catch (e) { aiResults[ix] = null; aiErrors.push(String(e && e.message || e)); } } }
      await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(function () { return aiWorker(); }));
      var aiOps = [], aiTally = {}, aiFailed = 0, aiOff = { yes: 0, no: 0, unknown: 0 };
      aiJobs.forEach(function (j, i) {
        var r = aiResults[i];
        if (!r) { aiFailed++; aiOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: { engagementAIFailedAt: new Date() } } } }); return; }
        var setA = engAI.aiSetFields(r, j);
        // the JD names a city while the board only gave a country/"Remote"
        try { if (engAI.isBareLocation(j.location) && r.ai.jdCity && !engAI.isBareLocation(r.ai.jdCity)) { setA.location = r.ai.jdCity; setA.locationOrig = j.location || ''; } } catch (e) {}
        aiOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: setA } } });
        aiTally[r.model] = (aiTally[r.model] || 0) + 1; aiOff[r.offshoreOk] = (aiOff[r.offshoreOk] || 0) + 1;
      });
      if (aiOps.length) await col.bulkWrite(aiOps, { ordered: false });
      var aiLeft = 0;
      if (!(Array.isArray(body.jobIds) && body.jobIds.length)) {
        var leftQ = { $or: [{ datePosted: { $gte: aiSince } }, { dateScanned: { $gte: aiSince } }], engagementAI: { $ne: true }, $nor: [{ engagementAIFailedAt: { $gte: new Date(Date.now() - 3600000) } }] };
        if (body.contractOnly !== false) leftQ.$and = aiQ.$and;
        aiLeft = await col.countDocuments(leftQ);
      }
      var aiErrTally = {}; aiErrors.forEach(function (e) { var k = String(e).slice(0, 60); aiErrTally[k] = (aiErrTally[k] || 0) + 1; });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ classified: aiOps.length - aiFailed, failed: aiFailed, picked: aiJobs.length, remaining: aiLeft, tally: aiTally, offshore: aiOff, errors: aiErrTally }) };
    }

    if (action === 'getRecentContracts') {
      var oneMonthAgo = new Date();
      oneMonthAgo.setMonth(oneMonthAgo.getMonth() - 1);
      var contracts = await col.find(applyScope({ jobType: 'Contract', $or: [{ datePosted: { $gte: oneMonthAgo } }, { dateScanned: { $gte: oneMonthAgo } }] }))
        .sort({ datePosted: -1, dateScanned: -1 })
        .project({ candidateCount: { $size: { $ifNull: ['$candidateProfiles', []] } }, engagementModel: 1, offshoreOk: 1, engagementEvidence: 1, engagementAI: 1, workMode: 1, domain: 1, title: 1, company: 1, companyType: 1, companySize: 1, companyLinkedin: 1, companyUrl: 1, location: 1, salary: 1, datePosted: 1, status: 1, source: 1, applyLink: 1, detectedCountry: 1, tools: 1, certifications: 1, experience: 1, contractDuration: 1 })
        .toArray();
      // #395: expose matched-consultant count, drop the heavy array
      contracts.forEach(function (c) { if (typeof c.candidateCount !== 'number') c.candidateCount = Array.isArray(c.candidateProfiles) ? c.candidateProfiles.length : 0; delete c.candidateProfiles; });   // #618: count computed in the projection
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ contracts: contracts }) };
    }

    // Check which companies need enrichment (size or contacts)
    if (action === 'getEnrichmentStatus') {
      var companies = body.companies || [];
      if (!companies.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ needsEnrichment: [] }) };
      var contactsCol = db.collection('contacts');
      var results = [];
      for (var ci = 0; ci < companies.length; ci++) {
        var comp = companies[ci];
        var compPattern = comp.replace(/[®™©]/g, '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        // Check if company has size
        var jobWithSize = await col.findOne({ company: { $regex: compPattern, $options: 'i' }, companySize: { $gt: 0 } });
        // Check if company has contacts
        var contactCount = await contactsCol.countDocuments({ company: { $regex: compPattern, $options: 'i' } });
        if (!jobWithSize || contactCount === 0) {
          results.push({ company: comp, hasSize: !!jobWithSize, hasContacts: contactCount > 0 });
        }
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ needsEnrichment: results }) };
    }

    // Get unique companies (for bulk enrichment)
    if (action === 'getUniqueCompanies') {
      var companies = await col.aggregate([
        { $match: { company: { $ne: null } } },
        { $group: { _id: { $toLower: '$company' }, company: { $first: '$company' }, companySize: { $first: '$companySize' }, companyLinkedin: { $first: '$companyLinkedin' }, companyUrl: { $first: '$companyUrl' }, companyType: { $first: '$companyType' } } },
        { $sort: { _id: 1 } }
      ]).toArray();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ companies: companies }) };
    }

    if (action === 'getContacts') {
      var contactsCol = db.collection('contacts');
      var compRaw = (body.company || '').replace(/[®™©]/g, '').trim();
      if (!compRaw) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ contacts: [] }) };
      var contacts = await contactsCol.find({ company: companyRe(compRaw) }).limit(20).toArray();
      // #733: also return the company's saved website and LinkedIn page, so the popup knows them when it is
      // opened from a list that carries only the company name (top-25 table)
      var cWeb = '', cLi = '', cType = '', cSize = 0;   // #734: type and size too, shown in the popup
      try {
        var cj = await col.find({ company: companyRe(compRaw) })
          .project({ companyUrl: 1, companyLinkedin: 1, companyType: 1, companySize: 1 }).limit(60).toArray();
        cj.forEach(function (j) {
          if (!cType && j.companyType) cType = String(j.companyType);
          var sz = parseInt(String(j.companySize || '').replace(/[^0-9]/g, '')) || 0; if (sz > cSize) cSize = sz;
          var u = String(j.companyUrl || ''), l = String(j.companyLinkedin || '');
          if (!cLi && /linkedin\.com\/company\//i.test(l)) cLi = l;
          if (!cLi && /linkedin\.com\/company\//i.test(u)) cLi = u;
          if (!cWeb && /^https?:\/\//i.test(u) && !/google\.[a-z.]+\/search|linkedin\.com|indeed\.|glassdoor\.|ziprecruiter\.|dice\.com/i.test(u)) cWeb = u;
        });
      } catch (e) {}
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ contacts: contacts, companyWebsite: cWeb, companyLinkedin: cLi, companyType: cType, companySize: cSize }) };
    }

    if (action === 'deleteContact') {
      var contactsCol = db.collection('contacts');
      var { ObjectId } = require('mongodb');
      await contactsCol.deleteOne({ _id: new ObjectId(body.contactId) });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ deleted: true }) };
    }

    // Update company size for all jobs of a company
    if (action === 'updateCompanySize' || action === 'updateCompanyInfo') {
      var compRawName = (body.company || '').replace(/[®™©]/g, '').trim();
      var compPattern = compRawName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      var compRegex = body.exactCompany ? ('^' + compPattern + '$') : compPattern;
      var setFields = {};
      if (body.companySize) {
        var sizeStr = String(body.companySize).replace(/[^0-9]/g, '');
        var sizeNum = parseInt(sizeStr);
        setFields.companySize = isNaN(sizeNum) ? 0 : sizeNum;
      }
      if (body.companyLinkedin) setFields.companyLinkedin = body.companyLinkedin;
      if (body.companyWebsite) setFields.companyUrl = body.companyWebsite;
      if (body.companyType) setFields.companyType = body.companyType;
      if (Object.keys(setFields).length === 0) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'No fields to update' }) };
      var result = await col.updateMany(
        { company: { $regex: compRegex, $options: 'i' } },
        { $set: setFields }
      );
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ modified: result.modifiedCount }) };
    }

    if (action === 'reExtract') {
      var allJobs = await col.find({}).project({ _id: 1, title: 1, titleClean: 1, description: 1, jobType: 1, jobTypeUpdatedAt: 1, remote: 1, tools: 1, compliance: 1, certifications: 1, experience: 1, salary: 1, contractDuration: 1 }).toArray();
      var TOOL_RE = /Microsoft\s*Defender(?:\s*(?:for\s*)?(?:Endpoint|Cloud|Identity|Office|365))?|Microsoft\s*Sentinel|Azure\s*Sentinel|Azure|Splunk|QRadar|CrowdStrike|SentinelOne|Palo\s*Alto|Cortex\s*XDR|Cortex\s*XSOAR|LogRhythm|Elastic\s*(?:Security|SIEM|Stack)|Chronicle|Google\s*Chronicle|Tenable|Qualys|Nessus|Rapid7|InsightVM|Carbon\s*Black|Fortinet|FortiSIEM|FortiGate|Check\s*Point|Cisco\s*(?:ASA|Firepower|SecureX|Umbrella)|Snort|Suricata|Wireshark|Burp\s*Suite|Metasploit|XSOAR|Phantom|Swimlane|KQL|SPL|YARA|Sigma|ServiceNow|Jira|Proofpoint|Mimecast|Zscaler|Okta|CyberArk|BeyondTrust|Varonis|DarkTrace|Vectra|Tanium|Exabeam|Securonix|NetWitness|ArcSight|AWS|Amazon\s*Web\s*Services|GuardDuty|AWS\s*(?:Security\s*Hub|CloudTrail|WAF|Shield|Inspector|Config|Macie)|GCP|Google\s*Cloud(?:\s*Platform)?|Security\s*Command\s*Center|Cloud\s*Armor|Prisma\s*Cloud|Wiz|Lacework|Orca\s*Security|Snyk|Aqua\s*Security|HashiCorp\s*Vault|Terraform|Ansible|Kubernetes|Docker|Jenkins|JavaScript|TypeScript|(?<![\w.])Java(?!Script)|\.NET(?:\s*Core)?|(?<!\w)C#|(?<!\w)C\+\+|Python|Bash|PowerShell|Golang|Go\s*Lang|Ruby|Perl|Rust|Scala|Kotlin|Shell\s*script(?:ing)?|SIEM|SOAR|EDR|XDR|NDR|IDS[\s\/]*IPS|DLP|WAF|CASB|CSPM|CWPP|CNAPP|IAM|PAM|MFA|SSO|UEBA|TCP\/IP|DNS|VPN|IPSec|LLM\s*(?:agents?|vulnerabilit(?:y|ies)|security|applications?|guardrails?)|Large\s*Language\s*Models?|LLMs?|RAG\s*(?:systems?|pipelines?|applications?)|Retrieval[\s-]*Augmented\s*Generation|\bRAG\b|GenAI|Generative\s*AI|Agentic\s*AI|AI\s*agents?|AI\s*(?:security|red\s*team(?:ing)?|governance)|AI\/ML\s*security|ML\s*security|Prompt\s*injection|LangChain|LangGraph|LlamaIndex|Vector\s*(?:databases?|stores?)|MLOps|LLMOps|SAST|DAST|CI\/CD|DevSecOps/gi;
      var COMP_RE = /SOC\s*2|SOC2|ISO\s*27001|ISO\s*27002|NIST\s*(?:SP\s*)?800-53|NIST\s*(?:SP\s*)?800-61|NIST\s*(?:SP\s*)?800-171|NIST\s*(?:SP\s*)?800-37|NIST\s*CSF|PCI[\s-]*DSS|HIPAA|GDPR|FedRAMP|HITRUST|CMMC|CCPA|FISMA|SOX|COBIT|CIS\s*Controls|CIS\s*Benchmarks|MITRE\s*ATT&CK|Zero\s*Trust|COSO|ITAR|NERC\s*CIP|FERPA|GLBA|DFARS|ISMS|ISO\s*22301|CSA\s*STAR|cyber\s*kill\s*chain|OWASP(?:\s*Top\s*(?:10|Ten)\s*for\s*LLMs?(?:\s*Applications?)?|\s*LLM\s*Top\s*(?:10|Ten)|\s*Top\s*(?:10|Ten)|\s*LLM|\s*ASVS|\s*SAMM|\s*MASVS)?|MITRE\s*ATLAS|NIST\s*AI\s*(?:RMF|Risk\s*Management\s*Framework)|ISO[\s\/]*IEC\s*42001|ISO\s*42001|EU\s*AI\s*Act|STRIDE|DREAD|OCTAVE|ISO\s*31000|NIST\s*RMF|STIX[\s\/]*TAXII|\bNIST\b/gi;
      // #454: canonical casing for stored values — without this, matches are stored
      // exactly as the JD wrote them ('zero trust' stays lowercase forever).
      var STORE_CASE = { 'zero trust': 'Zero Trust', 'mitre att&ck': 'MITRE ATT&CK', 'cyber kill chain': 'Cyber Kill Chain', 'soc2': 'SOC 2', 'nist csf': 'NIST CSF', 'nist rmf': 'NIST RMF', 'pci dss': 'PCI-DSS', 'owasp top 10': 'OWASP Top 10' };
      // #695: a short all-letter token (GRE, Scala, Rust, Perl, IAM, PAM ...) counts only when it stands alone, so
      // "escalation" is not Scala, "progress" is not GRE and "Zero Trust" is not Rust. A plural "s" is allowed (VPNs).
      function tokenMatches(text, re) {
        var out = [], m, rx = new RegExp(re.source, re.flags.indexOf('g') < 0 ? re.flags + 'g' : re.flags);
        while ((m = rx.exec(text))) {
          var v = m[0]; if (!v) { rx.lastIndex++; continue; }
          if (v.length <= 5 && /^[A-Za-z]+$/.test(v)) {
            var b = text.charAt(m.index - 1), a = text.charAt(m.index + v.length), a2 = text.charAt(m.index + v.length + 1);
            if (/[A-Za-z]/.test(b)) continue;
            if (/[A-Za-z]/.test(a) && !(/s/i.test(a) && !/[A-Za-z]/.test(a2))) continue;
          }
          out.push(v);
        }
        return out;
      }
      function uniqueMatch(text, re) {
        if (!text) return [];
        var m = tokenMatches(text, re), seen = {};
        return m.filter(function(v) { var k = v.toLowerCase().trim(); if (seen[k]) return false; seen[k] = true; return true; })
          .map(function(v) { return STORE_CASE[v.toLowerCase().trim()] || v; }).slice(0, 12);
      }
      // #452/#453: reExtract must also backfill contract durations — jobs scanned before
      // the duration extractor existed have none, and nothing else ever fills them.
      function extractCD(desc) {
        var d = (desc || '');
        var pats = [
          new RegExp('\\b(?:duration|length|term|period)\\s*(?:[\\-\u2013\u2014:]\\s*)?(\\d+)\\s*(?:[\\-\u2013\u2014]|to)\\s*(\\d+)\\s*(?:months?|mos?)', 'i'),
          new RegExp('\\b(\\d+)\\s*(?:[\\-\u2013\u2014]|to)\\s*(\\d+)\\s*(?:months?|mos?)\\s*(?:contract|engagement|initial|assignment)', 'i'),
          new RegExp('\\b(?:duration|length|term|period)\\s*(?:[\\-\u2013:]\\s*)?(\\d+)[\\s-]*(?:months?|mos?)', 'i'),
          new RegExp('\\b(\\d+)[\\s-]*(?:months?|mos?)\\s*(?:contract|engagement|assignment|initial|rolling|duration)', 'i'),
          new RegExp('\\b(?:initial\\s*)?(?:contract|engagement)(?:\\s+\\w+){0,2}\\s*(?:[\\-\u2013:(]\\s*)?(\\d+)[\\s-]*(?:months?|mos?)', 'i'),
          new RegExp('\\b(\\d+)[\\s-]*(?:year|yr)s?\\s*(?:\\w+\\s+){0,2}?(?:contract|engagement|assignment|role|position)', 'i')
        ];
        for (var i = 0; i < pats.length; i++) {
          var m = d.match(pats[i]);
          if (!m) continue;
          if (m[2] && i <= 1) {
            var r1 = parseInt(m[1]), r2 = parseInt(m[2]);
            if (r1 >= 1 && r1 <= 36 && r2 <= 36 && r2 > r1) return r1 + '-' + r2 + ' months';
            continue;
          }
          var n = parseInt(m[1]);
          if (i === 5) { if (n >= 1 && n <= 5) return n === 1 ? '1 year' : n + ' years'; continue; }
          if (n >= 1 && n <= 36) return n + ' months';
        }
        return '';
      }
      var updated = 0, ops = [];
      allJobs.forEach(function(j) {
        var d = (j.description || '');
        var t = (j.title || '');
        var fullText = t + ' ' + d;
        var changes = {};

        // Re-detect job type (re-evaluate all except manually edited)
        var contractSig = 0, fulltimeSig = 0;
        if (/\bcontract\b/i.test(t)) contractSig += 4;
        if (/\b(?:position|employment|job)\s*(?:type|status)\s*:?\s*contract\b/i.test(d)) contractSig += 4;
        if (/\bcontract\s*(?:position|role|opportunity|assignment|engagement)\b/i.test(d)) contractSig += 3;
        if (/\binitial\s*contract\s*:?\s*\d+/i.test(d)) contractSig += 3;
        if (/\b(?:IR35|W-?2|1099|C2C)\b/i.test(d)) contractSig += 3;
        if (/\b\d+\+?\s*(?:month|months)\s*(?:contract|engagement)\b/i.test(d)) contractSig += 3;
        if (/\b(?:likelihood\s*of\s*extension|option\s*to\s*extend)\b/i.test(d)) contractSig += 2;
        if (/\bcontract\s*(?:only|worker|staff)\b/i.test(d)) contractSig += 2;
        if (/\/\s*(?:hr|hour)\b/i.test(j.salary||'')) contractSig += 2;
        if (/\/\s*day\b/i.test(j.salary||'')) contractSig += 2;
        if (/\bfull[\s-]*time\b/i.test(t)) fulltimeSig += 3;
        if (/\b(?:position|employment|job)\s*(?:type|status)\s*:?\s*full[\s-]*time\b/i.test(d)) fulltimeSig += 4;
        if (/\bfull[\s-]*time\s*(?:position|role|opportunity|employee)\b/i.test(d)) fulltimeSig += 3;
        if (/\b(?:benefits|401k|PTO|paid\s*time\s*off|medical|dental)\b/i.test(d)) fulltimeSig += 2;
        if (/[£€]\s*\d/.test(j.salary || '')) fulltimeSig += 2;
        var newType = 'Full-time'; // default
        if (contractSig >= 3 && contractSig > fulltimeSig) newType = 'Contract';
        else if (/\bpart[\s-]*time\b/i.test(t) || /\b(?:position|employment)\s*(?:type|status)\s*:?\s*part[\s-]*time\b/i.test(d)) newType = 'Part-time';
        else if (/\bintern(?:ship)?\b/i.test(t)) newType = 'Internship';
        // Only update if not manually edited (no jobTypeUpdatedAt) or still default
        if (!j.jobTypeUpdatedAt && j.jobType !== newType) changes.jobType = newType;

        // #452/#453: backfill/refresh contract duration (never clears an existing value)
        var cd = extractCD(d);
        if (cd && cd !== j.contractDuration) changes.contractDuration = cd;

        // Re-detect remote (always re-evaluate)
        var newRemote = 'No';
        if (/\bLocation\s*:\s*Remote\b/i.test(d) || /\b(?:fully\s*remote|100%\s*remote|remote\s*(?:position|role|work|only)|work\s*(?:from\s*home|remotely))\b/i.test(d)) newRemote = 'Yes';
        else if (/\bhybrid\b/i.test(d)) newRemote = 'Hybrid';
        if (newRemote !== 'No' && j.remote !== newRemote) changes.remote = newRemote;

        // Re-extract tools (always - merge new with existing, apply proper casing)
        var TOOL_CASE = {'java':'Java','javascript':'JavaScript','typescript':'TypeScript','.net':'.NET','.net core':'.NET Core','c#':'C#','c++':'C++','rust':'Rust','scala':'Scala','kotlin':'Kotlin','shell script':'Shell Scripting','shell scripting':'Shell Scripting','ruby':'Ruby','perl':'Perl','python':'Python','bash':'Bash','powershell':'PowerShell','golang':'Golang','siem':'SIEM','soar':'SOAR','edr':'EDR','xdr':'XDR','ndr':'NDR','dlp':'DLP','waf':'WAF','casb':'CASB','cspm':'CSPM','cwpp':'CWPP','cnapp':'CNAPP','iam':'IAM','pam':'PAM','mfa':'MFA','sso':'SSO','ueba':'UEBA','tcp/ip':'TCP/IP','dns':'DNS','vpn':'VPN','ipsec':'IPSec','sast':'SAST','dast':'DAST','ci/cd':'CI/CD','devsecops':'DevSecOps','kql':'KQL','spl':'SPL','aws':'AWS','gcp':'GCP','ids/ips':'IDS/IPS','python':'Python','bash':'Bash','powershell':'PowerShell','kubernetes':'Kubernetes','docker':'Docker','terraform':'Terraform','ansible':'Ansible','jenkins':'Jenkins'};
        var COMP_CASE = {'nist':'NIST','isms':'ISMS','itar':'ITAR','fair':'FAIR','hipaa':'HIPAA','gdpr':'GDPR','fisma':'FISMA','ccpa':'CCPA','sox':'SOX','cobit':'COBIT','hitrust':'HITRUST','cmmc':'CMMC','fedramp':'FedRAMP','octave':'OCTAVE','stride':'STRIDE','dread':'DREAD','glba':'GLBA','ferpa':'FERPA','dfars':'DFARS','coso':'COSO'};
        function fixCase(val, caseMap) {
          var k = val.toLowerCase().trim();
          return caseMap[k] || val;
        }
        var newToolsArr = uniqueMatch(fullText, TOOL_RE);
        // Cleanup: remove incorrectly extracted values
        var BAD_TOOLS = {'go':1,'sso':0,'fair':0};  // 'go' always bad; others context-dependent
        var TOOL_REMOVE = /^go$/i;
        if (newToolsArr.length > 0 || (j.tools && j.tools !== 'See details')) {
          var existingTools = (j.tools && j.tools !== 'See details') ? j.tools.split(', ') : [];
          var merged = {}, mergedArr = [];
          existingTools.concat(newToolsArr).forEach(function(t) {
            var k = t.toLowerCase().trim();
            if (TOOL_REMOVE.test(k)) return; // Skip bad values
            if (!merged[k]) { merged[k] = true; mergedArr.push(fixCase(t, TOOL_CASE)); }
          });
          var newToolsStr = mergedArr.slice(0, 15).join(', ');
          if (newToolsStr !== j.tools) changes.tools = newToolsStr;
        }

        // Re-extract compliance (always - merge new with existing, apply proper casing)
        // #443: re-extract CERTIFICATIONS from the full description (previously we only
        // cleaned the existing list, so save-time misses could never heal). Strong regex
        // matches bare Security+/CySA+/CEH etc., not just CompTIA-prefixed forms.
        var CERT_RE2 = /CISSP|CISM|CISA|CEH|OSCP|OSCE|GPEN|GCIH|GCIA|GCED|GCFA|GCFE|GNFA|GMON|GCDA|GDAT|GSEC|GREM|GWAPT|GXPN|GSLC|GSNA|GPYC|GCTI|GCPN|GRID|CompTIA\s*Security\+|CompTIA\s*CySA\+|CompTIA\s*CASP\+|CompTIA\s*Network\+|CompTIA\s*Server\+|CompTIA\s*A\+|CompTIA\s*Linux\+|CompTIA\s*Cloud\+|CompTIA\s*PenTest\+|CompTIA\s*SecurityX|(?<![\w+])Security\+|(?<![\w+])Network\+|(?<![\w+])CySA\+|(?<![\w+])PenTest\+|(?<![\w+])CASP\+|SC-100|SC-200|SC-300|SC-400|AZ-\d{3}|DP-\d{3}|AI-\d{3}|MS-\d{3}|PL-\d{3}|MB-\d{3}|MD-\d{3}|CCSP|CCNA|CCNP|CCIE|CRISC|CGEIT|SSCP|CPTS|eJPT|eCPPT|PNPT|SANS|GIAC|ITIL|TOGAF|SABSA|PCNSE|NSE\s*[4-8]|Fortinet\s*NSE|Azure\s*Security\s*Engineer(?:\s*Associate)?|GICSP|DoD\s*8570|DoD\s*8140/gi;
        var newCertArr = uniqueMatch(fullText, CERT_RE2);
        if (newCertArr.length) {
          var existingCerts = (j.certifications && j.certifications !== 'See details') ? j.certifications.split(/,\s*/) : [];
          var seenCert = {}, mergedCerts = [];
          existingCerts.concat(newCertArr).forEach(function (cv) {
            cv = String(cv).trim(); if (!cv) return;
            var ck = cv.toLowerCase(); if (seenCert[ck]) return; seenCert[ck] = 1;
            mergedCerts.push(cv);
          });
          var mergedCertStr = mergedCerts.join(', ');
          if (mergedCertStr !== j.certifications) changes.certifications = mergedCertStr;
        }
        var newCompArr = uniqueMatch(fullText, COMP_RE);
        if (/Factor Analysis of Information Risk/i.test(fullText) || /\bFAIR\b(?=\s*(?:\(|model|framework|methodology|analysis|quantification|risk|standard|Institute|-based))/.test(fullText)) newCompArr.push('FAIR');   // #667
        if (newCompArr.length > 0 || (j.compliance && j.compliance !== 'See details')) {
          var existingComp = (j.compliance && j.compliance !== 'See details') ? j.compliance.split(', ') : [];
          var mergedC = {}, mergedCArr = [];
          existingComp.concat(newCompArr).forEach(function(c) {
            var k = c.toLowerCase().trim();
            if (!mergedC[k]) { mergedC[k] = true; mergedCArr.push(fixCase(c, COMP_CASE)); }
          });
          var newCompStr = mergedCArr.slice(0, 15).join(', ');
          if (newCompStr !== j.compliance) changes.compliance = newCompStr;
        }

        // Re-extract salary (always - fix wrong periods)
        var newSalary = null;
        // $180k-$230k
        var salK = d.match(/\$\s*([\d,.]+)\s*k\s*[\-\u2013to]+\s*\$?\s*([\d,.]+)\s*k/i);
        if (salK) {
          var kL = Math.round(parseFloat(salK[1].replace(/,/g,''))*1000);
          var kH = Math.round(parseFloat(salK[2].replace(/,/g,''))*1000);
          newSalary = '$'+kL.toLocaleString()+'-$'+kH.toLocaleString()+'/yr';
        }
        // $90-97hr (no slash)
        if (!newSalary) {
        var salNoSlash = d.match(/\$\s*([\d,.]+)\s*[\-\u2013to]+\s*\$?\s*([\d,.]+)\s*(hr|hour)\b/i);
        if (salNoSlash) newSalary = '$'+salNoSlash[1]+'-$'+salNoSlash[2]+'/hr';
        }
        // £ IR35 rate (always daily in UK)
        var salIR35 = d.match(/[£]\s*([\d,]+(?:\.\d{1,2})?)\s*[\-\u2013to]+\s*[£]?\s*([\d,]+(?:\.\d{1,2})?)\s*(?:per\s*day\s*)?(?:inside|outside)\s*IR35/i);
        if (salIR35) newSalary = '£'+salIR35[1]+'-£'+salIR35[2]+'/day';
        if (!newSalary) {
          var salIR35s = d.match(/[£]\s*([\d,]+(?:\.\d{1,2})?)\s*(?:per\s*day\s*)?(?:inside|outside)\s*IR35/i);
          if (salIR35s) newSalary = '£'+salIR35s[1]+'/day';
        }
        // £ with explicit day/hour
        var salGBPday = d.match(/[£]\s*([\d,]+(?:\.\d{1,2})?)\s*(?:\/|\s+)(per\s*day|day|per\s*hour|hour|per\s*week|week|per\s*month|month)/i);
        if (salGBPday) {
          var s6a = salGBPday[2].toLowerCase();
          newSalary = '£'+salGBPday[1]+(/day/.test(s6a)?'/day':/hour/.test(s6a)?'/hr':/week/.test(s6a)?'/wk':/month/.test(s6a)?'/mo':'/day');
        }
        if (!newSalary) {
          // $X to $Y/hr explicit
          var salExplicit = d.match(/\$\s*([\d,.]+)\s*(?:to|[\-\u2013])\s*\$?\s*([\d,.]+)\s*\/(hr|hour|mo|month|day|wk|week)/i);
          if (salExplicit) {
            var sfxE = {'hr':'/hr','hour':'/hr','mo':'/mo','month':'/mo','day':'/day','wk':'/wk','week':'/wk'};
            newSalary = '$'+salExplicit[1]+'-$'+salExplicit[2]+(sfxE[salExplicit[3].toLowerCase()]||'/hr');
          }
        }
        if (!newSalary) {
          // $ range with context
          var salRange = d.match(/\$\s*([\d,]+(?:\.\d{1,2})?)\s*[\-\u2013to]+\s*\$?\s*([\d,]+(?:\.\d{1,2})?)/i);
          if (salRange) {
            var ctx = d.substring(Math.max(0,d.indexOf(salRange[0])-40), d.indexOf(salRange[0])+salRange[0].length+60);
            var prd = '/yr';
            if (/per\s*hour|hourly|\/\s*hr|\bhr\b/i.test(ctx)) prd = '/hr';
            else if (/per\s*month|monthly|\/\s*mo/i.test(ctx)) prd = '/mo';
            else if (/per\s*day|\bday\b|daily|\/\s*day|IR35/i.test(ctx)) prd = '/day';
            else if (/per\s*week|weekly|\/\s*wk/i.test(ctx)) prd = '/wk';
            newSalary = '$'+salRange[1]+'-$'+salRange[2]+prd;
          }
        }
        if (!newSalary) {
          // Pay Rate: $60/hr
          var salRate = d.match(/(?:pay\s*rate|rate|hourly\s*rate)\s*:?\s*\$\s*([\d,.]+)\s*(?:\/|\s*per\s*)(hr|hour|day|mo|month)/i);
          if (salRate) {
            var sfxR = {'hr':'/hr','hour':'/hr','day':'/day','mo':'/mo','month':'/mo'};
            newSalary = '$'+salRate[1]+(sfxR[salRate[2].toLowerCase()]||'/hr');
          }
        }
        if (!newSalary) {
          // Standalone $XX/hr
          var salStandalone = d.match(/\$\s*([\d,.]+)\s*\/(hr|hour)/i);
          if (salStandalone) newSalary = '$'+salStandalone[1]+'/hr';
        }
        if (!newSalary) {
          // £ range
          var salGBP = d.match(/[£]\s*([\d,]+(?:\.\d{1,2})?)\s*[\-\u2013to]+\s*[£]?\s*([\d,]+)/i);
          if (salGBP) {
            var ctxG = d.substring(Math.max(0,d.indexOf(salGBP[0])-40), d.indexOf(salGBP[0])+salGBP[0].length+60);
            var prdG = /day/.test(ctxG)?'/day':/hour|hr/.test(ctxG)?'/hr':/month|mo/.test(ctxG)?'/mo':'/yr';
            newSalary = '£'+salGBP[1]+'-£'+salGBP[2]+prdG;
          }
        }
        if (newSalary && newSalary !== j.salary) changes.salary = newSalary;

        // Append contract duration to titleClean
        var tc = j.titleClean || j.title || '';
        if (!/\d+\s*(?:month|week|year)/i.test(tc)) {
          var durPatterns = [
            /(\d+)[\s-]+(?:months?|mos?)[\s-]+(?:contract|engagement|assignment|mandate|placement)/i,
            /(\d+)[\s-]+(?:months?|mos?)[\s\w-]{0,20}(?:contract|engagement|assignment|mandate|placement)/i,
            /\((\d+)[\s-]+(?:months?|mos?)[\s-]*(?:contract|engagement|mandate)?\)/i,
            /(?:initial\s*)?(?:contract|engagement|assignment|duration|period|length|mandate)\s*(?:of|:)?\s*(\d+)[\s-]*\+?\s*(?:months?|mos?)\b/i,
            /(\d+)[\s-]*\+?\s*(?:months?|mos?)[\s-]*(?:contract|engagement|assignment|duration|renewable|mandate|placement)\b/i,
            /(?:for\s*a?\s*)(\d+)[\s-]*(?:months?|mos?)[\s-]*(?:contract|mandate|engagement|assignment|period|placement)\b/i,
            /\ba\s+(\d+)[\s-]*(?:months?|mos?)\b[^.]{0,40}\b(?:contract|mandate|engagement)\b/i,
            /(\d+)[\s-]*\+?\s*(?:weeks?|wks?)[\s-]*(?:contract|engagement|assignment|mandate)\b/i,
            /(?:contract|engagement|mandate)\s*(?:of|:)?\s*(\d+)[\s-]*\+?\s*(?:weeks?|wks?)\b/i,
            /(\d+)[\s-]*\+?\s*(?:years?|yrs?)[\s-]*(?:contract|engagement|assignment|mandate)\b/i,
            /(?:contract|engagement|mandate)\s*(?:of|:)?\s*(\d+)[\s-]*\+?\s*(?:years?|yrs?)\b/i,
            /(\d+)[\s-]*\+?\s*days?[\s-]*(?:contract|engagement|assignment|mandate)\b/i,
            /(?:contract|engagement|mandate|duration)\s*(?:of|:)?\s*(\d+)[\s-]*\+?\s*days?\b/i,
            /duration\s*:?\s*[\n\r\s]*(\d+)\s*(?:days?|months?|weeks?|years?)\b/i,
          ];
          for (var dp = 0; dp < durPatterns.length; dp++) {
            var durMatch = (t + ' ' + d).match(durPatterns[dp]);
            if (durMatch) {
              var durNum = durMatch[1];
              var durUnit = /week/i.test(durMatch[0]) ? ' Weeks' : /year/i.test(durMatch[0]) ? ' Years' : /day/i.test(durMatch[0]) ? ' Days' : ' Months';
              changes.titleClean = tc + ' - ' + durNum + durUnit;
              break;
            }
          }
        }

        // Cleanup certifications: remove non-cybersecurity certs (CKA, CKAD, CKS)
        var CERT_REMOVE = /^(?:cka|ckad|cks|zero\s*trust)$/i;
        var certBase = changes.certifications !== undefined ? changes.certifications : j.certifications; // #443: respect freshly merged value
        if (certBase && certBase !== 'See details') {
          var certParts = certBase.split(/[,\n]+/).map(function(c){return c.trim()}).filter(Boolean);
          var cleanedCerts = certParts.filter(function(c) { return !CERT_REMOVE.test(c); });
          if (cleanedCerts.length < certParts.length) {
            changes.certifications = cleanedCerts.length ? cleanedCerts.join(', ') : 'See details';
          }
        }

        // Dedup experience
        if (j.experience && j.experience !== 'Not specified') {
          var expParts = j.experience.split(', ');
          var seen = {}, deduped = [];
          expParts.forEach(function(p) { var k = p.toLowerCase().trim(); if (!seen[k]) { seen[k] = true; deduped.push(p); } });
          if (deduped.length < expParts.length) changes.experience = deduped.join(', ');
        }

        // Re-extract experience from description if currently empty/Not specified
        if ((!j.experience || j.experience === 'Not specified') && j.description) {
          var desc = j.description.replace(/<br\s*\/?>/gi, '\n').replace(/<\/?(p|div|li|ul|ol|h[1-6])[^>]*>/gi, '\n').replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&#?\w+;/g, ' ');
          var expParts2 = [], seenExp = {};
          // Pattern A: "X+ years of experience in [field]"
          var pA = /(\d+)(?:\+|\s*plus)?\s*(?:years?|yrs?)['\u2019]?\s*(?:of\s*)?(?:\w+\s*)?(?:experience|expertise|background)\s*(?:in|with|as|focused\s*on|implementing|deploying|working\s*(?:in|with)|supporting|managing|performing|using|on)?\s*([\w\s,\/&\-()]+?)(?:\.|;|\n|$|,\s*(?:with|including|and|or))/gi;
          var em; while ((em = pA.exec(desc)) !== null && expParts2.length < 4) {
            var yr = parseInt(em[1]); if (yr < 1 || yr > 30) continue;
            var ctx = em[2].trim().slice(0, 35).replace(/\s+\S{0,4}$/, '').replace(/^\s*(?:a|an|the)\s+/i, '');
            if (ctx.length >= 3) { var k = ctx.substring(0,25).toLowerCase(); if (!seenExp[k]) { seenExp[k] = true; expParts2.push(yr+'+ yr '+ctx); } }
          }
          // Pattern B: "X-Y years [of experience]"
          var pB = /(\d+)\s*[\-\u2013\u2014]+\s*(\d+)\s*(?:years?|yrs?)\s*(?:of\s*)?(?:[\w\s]*?)(?:experience|expertise)?/gi;
          while ((em = pB.exec(desc)) !== null && expParts2.length < 4) {
            var y1 = parseInt(em[1]), y2 = parseInt(em[2]);
            if (y1 >= 1 && y1 <= 30 && y2 > y1 && y2 <= 30 && !(y1 === 1 && (y2 === 5 || y2 === 10))) {
              var k2 = 'range'+y1+'-'+y2; if (!seenExp[k2]) { seenExp[k2] = true; expParts2.push(y1+'-'+y2+' years'); }
            }
          }
          // Pattern C: "X+ years in [field]" (no experience keyword, common in LinkedIn)
          var pC = /(?:^|[\n\u2022\-\*;,])\s*(\d+)(?:\+|\s*plus)?\s*(?:years?|yrs?)['\u2019]?\s*(?:of\s*)?(?:in|with)\s+([\w\s,\/&\-]+?)(?:\.|;|\n|$|,)/gim;
          while ((em = pC.exec(desc)) !== null && expParts2.length < 4) {
            var yr3 = parseInt(em[1]); if (yr3 < 1 || yr3 > 30) continue;
            var ctx3 = em[2].trim().slice(0, 35).replace(/\s+\S{0,4}$/, '').replace(/^\s*(?:a|an|the)\s+/i, '');
            if (ctx3.length >= 3 && !/\b(?:the company|business|prison|service)\b/i.test(ctx3)) {
              var k3 = ctx3.substring(0,25).toLowerCase(); if (!seenExp[k3]) { seenExp[k3] = true; expParts2.push(yr3+'+ yr '+ctx3); }
            }
          }
          if (expParts2.length > 0) changes.experience = expParts2.join(', ');
        }

        if (Object.keys(changes).length > 0) {
          changes.reExtractedAt = new Date();
          ops.push({ updateOne: { filter: { _id: j._id }, update: { $set: changes } } });
          updated++;
        }
      });
      if (ops.length > 0) await col.bulkWrite(ops, { ordered: false });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ total: allJobs.length, updated: updated }) };
    }

    // ACTION: fixCompanyUrls - move LinkedIn URLs from companyUrl to companyLinkedin
    if (action === 'fixCompanyUrls') {
      // Find records where companyUrl contains linkedin.com
      var linkedinInUrl = await col.find({
        companyUrl: { $regex: /linkedin\.com\/company/i }
      }).project({ _id: 1, company: 1, companyUrl: 1, companyLinkedin: 1 }).toArray();

      var ops = [];
      linkedinInUrl.forEach(function(j) {
        var update = {};
        // Move LinkedIn URL to companyLinkedin if empty
        if (!j.companyLinkedin || j.companyLinkedin === '') {
          update.companyLinkedin = j.companyUrl;
        }
        // Clear companyUrl (it's a LinkedIn URL, not a website)
        update.companyUrl = '';
        ops.push({ updateOne: { filter: { _id: j._id }, update: { $set: update } } });
      });

      if (ops.length > 0) await col.bulkWrite(ops, { ordered: false });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ total: linkedinInUrl.length, fixed: ops.length }) };
    }

    // ACTION: fixCompanyTypes - set empty companyType to Enterprise (default)
    if (action === 'fixCompanyTypes') {
      // Known classification lists
      var JOB_BOARDS = /\b(?:indeed|glassdoor|ziprecruiter|monster|careerbuilder|dice|linkedin|hired|angel\.co|wellfound|simplyhired|ladders|lensa|talent\.com|themuse|remote\.co|flexjobs|weworkremotely|remoteok|jobvite|greenhouse|lever|workday|smartrecruiters|icims|jazz\s*hr|breezy\s*hr|bamboo\s*hr|bullhorn|clearance\s*jobs|usajobs|governmentjobs|govcio|clearancejobs|cybercoders)\b/i;
      var STAFFING = /\b(?:robert\s*half|hays|adecco|randstad|manpower|kelly\s*services|kforce|insight\s*global|teksystems|apex\s*systems|modis|aston\s*carter|aerotek|beacon\s*hill|cybercoders|michael\s*page|page\s*group|harvey\s*nash|nigel\s*frank|brewer\s*morris|la\s*fosse|barclay\s*simpson|spencer\s*ogden|lorien|reed|huxley|sthree|talentworks|glocomms|akkodis|mondo|addison\s*group|vaco|judge\s*group|motionpoint|genesis10|artech|compuGain|aquent|mastech|net2source|softnice|synergy|hirekeyz|teksky|collabera|wipro)\b/i;

      var allRecs = await col.find({
        $or: [{ companyType: null }, { companyType: '' }, { companyType: { $exists: false } }, { companyType: 'IT Consulting' }]
      }).project({ _id: 1, company: 1, description: 1 }).toArray();

      var ops = [];
      allRecs.forEach(function(j) {
        var name = (j.company || '');
        var nameLower = name.toLowerCase();
        var desc = (j.description || '').slice(0, 2000).toLowerCase();
        var type = 'Enterprise'; // default

        // Check company NAME for classification (not description — too many false positives)
        if (JOB_BOARDS.test(nameLower)) type = 'Job Board';
        else if (STAFFING.test(nameLower)) type = 'Staffing/Recruiting';
        // Consulting: check company NAME only (not description)
        else if (/\bconsult(?:ing|ants?|ancy)\b|\badvisory\b|\bprofessional\s*services\b|\bsystem\s*integrat/i.test(nameLower)) type = 'IT Consulting';
        // MSSP/MDR: description is OK (specific enough terms)
        else if (/\bmssp\b|\bmdr\b|managed\s*(?:security|detection|soc)|security\s*(?:operations\s*center|service\s*provider)/i.test(desc)) type = 'MSSP/MDR';
        // Government: description is OK (specific terms)
        else if (/\bgovernment\b|\bfederal\b|\bdod\b|\bdefense\b|\bintelligence\s*community\b|\bclearance\b/i.test(desc)) type = 'Government';
        // Startup: description is OK
        else if (/\bstartup\b|\bseries\s*[a-d]\b|\bfounded\s*in\s*20[12]\d\b/i.test(desc)) type = 'Startup';

        ops.push({ updateOne: { filter: { _id: j._id }, update: { $set: { companyType: type } } } });
      });

      if (ops.length > 0) await col.bulkWrite(ops, { ordered: false });

      // Count breakdown
      var counts = await col.aggregate([
        { $group: { _id: '$companyType', count: { $sum: 1 } } },
        { $sort: { count: -1 } }
      ]).toArray();

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ total: allRecs.length, fixed: ops.length, breakdown: counts }) };
    }

    // ACTION: fixCountries - comprehensive country detection and fix
    if (action === 'fixCountries') {
      var ccMap = {'US':'United States','CA':'Canada','GB':'United Kingdom','UK':'United Kingdom','IN':'India','AU':'Australia','DE':'Germany','FR':'France','JP':'Japan','SG':'Singapore','NL':'Netherlands','IE':'Ireland','CH':'Switzerland','SE':'Sweden','AE':'United Arab Emirates','IL':'Israel','BR':'Brazil','MX':'Mexico','NZ':'New Zealand','ZA':'South Africa','ES':'Spain','IT':'Italy','PL':'Poland','EG':'Egypt','MY':'Malaysia','PH':'Philippines','TH':'Thailand','ID':'Indonesia','KR':'South Korea','TW':'Taiwan','HK':'Hong Kong','PK':'Pakistan','SA':'Saudi Arabia','QA':'Qatar','NG':'Nigeria','KE':'Kenya','PT':'Portugal','CZ':'Czech Republic','RO':'Romania','BE':'Belgium','AT':'Austria','TR':'Turkey','RU':'Russia','UA':'Ukraine','NO':'Norway','DK':'Denmark','FI':'Finland','HU':'Hungary','GR':'Greece','BH':'Bahrain','KW':'Kuwait','CL':'Chile','CO':'Colombia','AR':'Argentina','PE':'Peru','BD':'Bangladesh','MA':'Morocco','GH':'Ghana','LU':'Luxembourg','OM':'Oman'};
      // Country patterns in URLs/domains
      var urlCountryMap = {'egypt':'Egypt','india':'India','uk.':'United Kingdom','australia':'Australia','canada':'Canada','germany':'Germany','france':'France','japan':'Japan','singapore':'Singapore','malaysia':'Malaysia','philippines':'Philippines','brazil':'Brazil','mexico':'Mexico','southafrica':'South Africa','nigeria':'Nigeria','kenya':'Kenya','israel':'Israel','dubai':'United Arab Emirates','uae':'United Arab Emirates','hongkong':'Hong Kong','saudi':'Saudi Arabia'};
      // Country names in text
      var textCountryPatterns = [
        [/\bEgypt\b/i, 'Egypt'], [/\bMalaysia\b/i, 'Malaysia'], [/\bPhilippines\b/i, 'Philippines'],
        [/\bThailand\b/i, 'Thailand'], [/\bIndonesia\b/i, 'Indonesia'], [/\bSouth\s*Korea\b/i, 'South Korea'],
        [/\bTaiwan\b/i, 'Taiwan'], [/\bHong\s*Kong\b/i, 'Hong Kong'], [/\bPakistan\b/i, 'Pakistan'],
        [/\bBangladesh\b/i, 'Bangladesh'], [/\bTurkey\b|\bTürkiye\b/i, 'Turkey'],
        [/\bSaudi\s*Arabia\b/i, 'Saudi Arabia'], [/\bQatar\b/i, 'Qatar'], [/\bBahrain\b/i, 'Bahrain'],
        [/\bUnited\s*Arab\s*Emirates\b|\bU\.?A\.?E\.?\b/i, 'United Arab Emirates'], [/\bOman\b/i, 'Oman'], [/\bKuwait\b/i, 'Kuwait'],
        [/\bKuwait\b/i, 'Kuwait'], [/\bNigeria\b/i, 'Nigeria'], [/\bKenya\b/i, 'Kenya'],
        [/\bGhana\b/i, 'Ghana'], [/\bMorocco\b/i, 'Morocco'],
        [/\bUnited\s*States\b|\bUSA\b/i, 'United States'], [/\bUnited\s*Kingdom\b/i, 'United Kingdom'],
        [/\bCanada\b/i, 'Canada'], [/\bIndia\b/i, 'India'], [/\bAustralia\b/i, 'Australia'],
        [/\bGermany\b/i, 'Germany'], [/\bFrance\b/i, 'France'], [/\bJapan\b/i, 'Japan'],
        [/\bSingapore\b/i, 'Singapore'], [/\bNetherlands\b/i, 'Netherlands'],
        [/\bIreland\b/i, 'Ireland'], [/\bSwitzerland\b/i, 'Switzerland'],
        [/\bSweden\b/i, 'Sweden'], [/\bIsrael\b/i, 'Israel'],
        [/\bBrazil\b/i, 'Brazil'], [/\bMexico\b/i, 'Mexico'],
        [/\bNew\s*Zealand\b/i, 'New Zealand'], [/\bSouth\s*Africa\b/i, 'South Africa'],
        [/\bSpain\b/i, 'Spain'], [/\bItaly\b/i, 'Italy'], [/\bPoland\b/i, 'Poland'],
      ];
      var US_STATE_NAMES = /\b(?:Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|Wisconsin|Wyoming|District of Columbia)\b/i;
      var US_STATE_CD = /,\s*(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b/;
      var US_CITIES = /\b(?:New York|Los Angeles|Chicago|Houston|Phoenix|Dallas|San Jose|Austin|San Francisco|Seattle|Denver|Nashville|Washington|Boston|Portland|Las Vegas|Baltimore|Atlanta|Raleigh|Miami|Tampa|Orlando|Minneapolis|Cleveland|Pittsburgh|Cincinnati|Irvine|Arlington|Plano|Durham|Richmond|Huntsville|McLean|Tysons|Bethesda|Herndon|Reston|Chantilly|Springfield|Columbia|Annapolis|Fort Meade|Salt Lake City|Charlotte|San Diego|Sacramento|Philadelphia|Detroit|Memphis|Louisville|Milwaukee|San Antonio|Jacksonville|Fort Worth|Columbus|Indianapolis|Virginia Beach|Oklahoma City|Albuquerque|Tucson|Fresno|Mesa|Kansas City|Omaha|Colorado Springs|Long Beach|Scottsdale|Chandler|Gilbert|Boise|Quantico|Fort Belvoir|Lake Mary|Sterling|Manassas|Ewing)\b/i;
      var UK_CITIES = /\b(?:London|Manchester|Birmingham|Leeds|Glasgow|Edinburgh|Bristol|Liverpool|Sheffield|Newcastle|Nottingham|Cardiff|Belfast|Cambridge|Oxford|Reading|Southampton|Brighton|Cheltenham|Canary Wharf|Milton Keynes)\b/i;
      var CA_CITIES = /\b(?:Toronto|Vancouver|Montreal|Ottawa|Calgary|Edmonton|Winnipeg|Quebec|Hamilton|Mississauga|Kitchener|Halifax|Victoria)\b/i;
      var IN_CITIES = /\b(?:Bangalore|Bengaluru|Mumbai|Hyderabad|Pune|Delhi|New Delhi|Chennai|Kolkata|Noida|Gurgaon|Gurugram|Ahmedabad|Jaipur|Lucknow|Kochi|Chandigarh|Indore|Thiruvananthapuram)\b/i;
      var AU_CITIES = /\b(?:Sydney|Melbourne|Brisbane|Perth|Adelaide|Canberra|Hobart|Darwin|Gold Coast)\b/i;
      var DE_CITIES = /\b(?:Berlin|Munich|Frankfurt|Hamburg|Stuttgart|Dusseldorf|Cologne|Bonn|Leipzig|Dresden)\b/i;
      var CITY_COUNTRY_MAP = [
        [/\b(?:Paris|Lyon|Marseille|Toulouse|Nice|Nantes|Strasbourg|Lille)\b/i, 'France'],
        [/\b(?:Tokyo|Osaka|Yokohama|Nagoya|Kyoto)\b/i, 'Japan'],
        [/\b(?:Dublin|Cork|Galway|Limerick)\b/i, 'Ireland'],
        [/\b(?:Amsterdam|Rotterdam|The Hague|Utrecht|Eindhoven)\b/i, 'Netherlands'],
        [/\b(?:Zurich|Geneva|Basel|Bern|Lausanne)\b/i, 'Switzerland'],
        [/\b(?:Stockholm|Gothenburg|Malmo)\b/i, 'Sweden'],
        [/\b(?:Dubai|Abu Dhabi|Sharjah)\b/i, 'United Arab Emirates'],
        [/\b(?:Tel Aviv|Jerusalem|Haifa)\b/i, 'Israel'],
        [/\b(?:Sao Paulo|Rio de Janeiro|Brasilia)\b/i, 'Brazil'],
        [/\b(?:Mexico City|Guadalajara|Monterrey)\b/i, 'Mexico'],
        [/\b(?:Kuala Lumpur|Penang|Johor|Cyberjaya)\b/i, 'Malaysia'],
        [/\b(?:Hong Kong)\b/i, 'Hong Kong'],
        [/\b(?:Seoul|Busan|Incheon)\b/i, 'South Korea'],
        [/\b(?:Riyadh|Jeddah|Dammam)\b/i, 'Saudi Arabia'],
        [/\b(?:Doha)\b/i, 'Qatar'],
        [/\b(?:Manama)\b/i, 'Bahrain'],
        [/\b(?:Madrid|Barcelona|Valencia|Seville)\b/i, 'Spain'],
        [/\b(?:Rome|Milan|Turin|Naples)\b/i, 'Italy'],
        [/\b(?:Warsaw|Krakow|Wroclaw|Gdansk)\b/i, 'Poland'],
        [/\b(?:Brussels|Antwerp|Ghent)\b/i, 'Belgium'],
        [/\b(?:Vienna|Graz|Linz)\b/i, 'Austria'],
        [/\b(?:Oslo|Bergen|Trondheim)\b/i, 'Norway'],
        [/\b(?:Copenhagen|Aarhus)\b/i, 'Denmark'],
        [/\b(?:Helsinki|Espoo|Tampere)\b/i, 'Finland'],
        [/\b(?:Prague|Brno)\b/i, 'Czech Republic'],
        [/\b(?:Bucharest|Cluj)\b/i, 'Romania'],
        [/\b(?:Budapest|Debrecen)\b/i, 'Hungary'],
        [/\b(?:Lisbon|Porto)\b/i, 'Portugal'],
        [/\b(?:Auckland|Wellington|Christchurch)\b/i, 'New Zealand'],
        [/\b(?:Cape Town|Johannesburg|Durban|Pretoria)\b/i, 'South Africa'],
        [/\b(?:Lagos|Abuja)\b/i, 'Nigeria'],
        [/\b(?:Nairobi|Mombasa)\b/i, 'Kenya'],
        [/\b(?:Cairo|Alexandria)\b/i, 'Egypt'],
        [/\bSingapore\b/i, 'Singapore'],
      ];

      function detectFromAll(j) {
        var loc = j.location || '';
        var src = j.applyLink || j.source || '';
        var comp = j.company || '';
        var text = (j.title || '') + ' ' + comp + ' ' + (j.description || '').slice(0, 2000);

        // Check 1: 2-letter code at end of location
        var ccMatch = loc.match(/,\s*([A-Z]{2})\s*$/);
        if (ccMatch && ccMap[ccMatch[1]]) return ccMap[ccMatch[1]];

        // Check 2: 2-letter code anywhere in location (e.g. "HK" standalone)
        var parts = loc.split(/[,\s]+/);
        for (var p = 0; p < parts.length; p++) {
          var code = parts[p].trim().toUpperCase();
          if (code.length === 2 && ccMap[code] && code !== 'IN') return ccMap[code];
        }

        // Check 3: Source URL domain
        var srcLower = src.toLowerCase();
        for (var uk in urlCountryMap) {
          if (srcLower.indexOf(uk) !== -1) return urlCountryMap[uk];
        }

        // Check 4: Company name has country (e.g. "Solutions - Egypt")
        for (var tp = 0; tp < textCountryPatterns.length; tp++) {
          if (textCountryPatterns[tp][0].test(comp)) return textCountryPatterns[tp][1];
        }

        // Check 5: Location has country/state names or known cities
        // 5-pre: explicit country name in location wins (avoids "Melbourne, Victoria, Australia" → Canada via "Victoria")
        if (/\bAustralia\b/i.test(loc)) return 'Australia';
        if (/\bNew\s*Zealand\b/i.test(loc)) return 'New Zealand';
        if (/\bUnited\s*States\b|\bUSA\b/i.test(loc)) return 'United States';
        if (/\bCanada\b/i.test(loc)) return 'Canada';
        if (US_STATE_NAMES.test(loc) || US_STATE_CD.test(loc) || US_CITIES.test(loc)) return 'United States';
        if (UK_CITIES.test(loc)) return 'United Kingdom';
        if (CA_CITIES.test(loc)) return 'Canada';
        if (IN_CITIES.test(loc)) return 'India';
        if (AU_CITIES.test(loc)) return 'Australia';
        if (DE_CITIES.test(loc)) return 'Germany';
        for (var cm = 0; cm < CITY_COUNTRY_MAP.length; cm++) {
          if (CITY_COUNTRY_MAP[cm][0].test(loc)) return CITY_COUNTRY_MAP[cm][1];
        }
        // Check 5b: full country NAME present in the location string (e.g. "Ras al-Khaimah, United Arab Emirates", "United Arab Emirates")
        for (var tpl = 0; tpl < textCountryPatterns.length; tpl++) {
          if (textCountryPatterns[tpl][0].test(loc)) return textCountryPatterns[tpl][1];
        }
        // Check 5c: additional UK / Germany / UAE area-cities not in the main lists
        if (/\b(?:Swansea|Newport|Wrexham|Aberdeen|Dundee|Inverness|Exeter|Plymouth|Norwich|York|Bath|Coventry|Leicester|Derby)\b/i.test(loc)) return 'United Kingdom';
        if (/\b(?:Kempten|Augsburg|Nuremberg|Nürnberg|Mannheim|Karlsruhe|Freiburg|Heidelberg|Wolfsburg|Ingolstadt|Regensburg|Ulm)\b/i.test(loc)) return 'Germany';
        if (/\b(?:Ras al[\s-]?Khaimah|Ajman|Fujairah|Umm al[\s-]?Quwain|Al Ain)\b/i.test(loc)) return 'United Arab Emirates';

        // Check 6: Description/title has country names or known cities
        for (var tp2 = 0; tp2 < textCountryPatterns.length; tp2++) {
          if (textCountryPatterns[tp2][0].test(text)) return textCountryPatterns[tp2][1];
        }
        if (US_STATE_NAMES.test(text) || US_CITIES.test(text)) return 'United States';
        if (UK_CITIES.test(text)) return 'United Kingdom';
        if (CA_CITIES.test(text)) return 'Canada';
        if (IN_CITIES.test(text)) return 'India';
        if (AU_CITIES.test(text)) return 'Australia';
        if (DE_CITIES.test(text)) return 'Germany';
        for (var cm2 = 0; cm2 < CITY_COUNTRY_MAP.length; cm2++) {
          if (CITY_COUNTRY_MAP[cm2][0].test(text)) return CITY_COUNTRY_MAP[cm2][1];
        }

        // Check 7: searchCountry fallback FIRST (before script detection, so JP/AE/SA Remote jobs resolve)
        // Japanese Kanji overlaps the Chinese unicode range, so script detection alone mislabels JP jobs.
        if (j.searchCountry) {
          var scLowerEarly = j.searchCountry.toLowerCase();
          if (ccMap[scLowerEarly.toUpperCase()]) return ccMap[scLowerEarly.toUpperCase()];
        }

        // Check 8: Detect non-English text by script (don't default to US/UK)
        var descSample = (j.description || '').slice(0, 500);
        if (/[\u3040-\u309F\u30A0-\u30FF]/.test(descSample)) return 'Japan'; // Japanese kana → definitely Japan
        if (/[\uAC00-\uD7AF]/.test(descSample)) return 'South Korea';
        if (/[\u0E00-\u0E7F]/.test(descSample)) return 'Thailand';
        if (/[\u0900-\u097F]/.test(descSample)) return 'India'; // Hindi
        if (/[\u0600-\u06FF\u0750-\u077F]/.test(descSample)) return null; // Arabic - ambiguous
        if (/[\u4E00-\u9FFF]/.test(descSample)) return null; // Chinese (only if no searchCountry matched above)
        if (/[\u0400-\u04FF]/.test(descSample)) return null; // Cyrillic

        return null;
      }

      // Pass 1: Check ALL records for misclassification
      var allRecs = await col.find({}).project({ _id: 1, location: 1, detectedCountry: 1, title: 1, description: 1, searchCountry: 1, applyLink: 1, source: 1, company: 1 }).toArray();
      var fixOps = [];
      var misclassifiedFixed = 0;
      // Also unify GB → United Kingdom
      allRecs.forEach(function(j) {
        if (j.detectedCountry === 'GB' || j.detectedCountry === 'UK') {
          fixOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: { detectedCountry: 'United Kingdom' } } } });
          misclassifiedFixed++;
          return;
        }
        var detected = detectFromAll(j);
        if (detected && j.detectedCountry !== detected) {
          fixOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: { detectedCountry: detected } } } });
          misclassifiedFixed++;
        }
      });
      if (fixOps.length > 0) await col.bulkWrite(fixOps, { ordered: false });

      // Count remaining unknowns
      var remaining = await col.countDocuments({ $or: [{ detectedCountry: 'Unknown' }, { detectedCountry: null }, { detectedCountry: '' }] });

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ total: allRecs.length, fixed: misclassifiedFixed, remaining: remaining }) };
    }

    // ACTION: fixDescriptions - clean HTML/CSS, fix URLs, fix Remote locations
    if (action === 'fixDescriptions') {
      // Fix old btnI company URLs
      var btnIfix = await col.updateMany(
        { companyUrl: { $regex: 'btnI=1' } },
        [{ $set: { companyUrl: { $replaceAll: { input: '$companyUrl', find: 'btnI=1&', replacement: '' } } } }]
      );
      var urlsFixed = btnIfix.modifiedCount || 0;

      // Fix "Remote" locations by extracting city from description
      var remotes = await col.find({ location: 'Remote' }).project({ _id: 1, description: 1, company: 1, detectedCountry: 1 }).toArray();
      var locsFixed = 0;
      var locOps = [];
      var cityPatterns = [
        /(?:Location|Office|Based\s*in|Work\s*Location|Job\s*Location|Position\s*Location|Standort|Lieu|Ubicación)\s*:?\s*([A-Z\u00C0-\u024F][a-z\u00C0-\u024F]+(?:[\s,\-]+[A-Z\u00C0-\u024F][a-z\u00C0-\u024F]+){0,3})/,
        /(?:Onsite|On-site|Hybrid)\s*(?:[\-–:]\s*)?([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)/,
      ];
      remotes.forEach(function(j) {
        var d = (j.description || '').slice(0, 3000);
        for (var i = 0; i < cityPatterns.length; i++) {
          var m = d.match(cityPatterns[i]);
          if (m && m[1] && m[1].length > 2 && m[1].length < 50) {
            var city = m[1].trim().replace(/[,\s]+$/, '');
            if (/^(?:Remote|Hybrid|The|This|Our|Full|Part|Any|Not|See|TBD)$/i.test(city)) continue;
            var newLoc = city;
            if (j.detectedCountry && j.detectedCountry !== 'Unknown') newLoc += ', ' + j.detectedCountry;
            locOps.push({ updateOne: { filter: { _id: j._id }, update: { $set: { location: newLoc } } } });
            locsFixed++;
            break;
          }
        }
      });
      if (locOps.length > 0) await col.bulkWrite(locOps, { ordered: false });

      var dirty = await col.find({ description: { $regex: '<style|<script|<[a-z]|\\{\\s*[a-z-]+\\s*:', $options: 'i' } })
        .project({ _id: 1, description: 1 }).toArray();
      var fixed = 0;
      var ops = [];
      dirty.forEach(function(j) {
        var desc = j.description || '';
        var clean = desc
          .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, '')
          .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '')
          .replace(/<br\s*\/?>/gi, '\n')
          .replace(/<\/p>/gi, '\n\n')
          .replace(/<\/li>/gi, '\n')
          .replace(/<li[^>]*>/gi, '• ')
          .replace(/<\/h[1-6]>/gi, '\n')
          .replace(/<[^>]+>/g, ' ')
          .replace(/\{[^}]*\}/g, '')
          .replace(/&nbsp;/gi, ' ')
          .replace(/&amp;/gi, '&')
          .replace(/&lt;/gi, '<')
          .replace(/&gt;/gi, '>')
          .replace(/&quot;/gi, '"')
          .replace(/&#39;/gi, "'")
          .replace(/\s{3,}/g, '\n\n')
          .trim();
        if (clean !== desc) {
          ops.push({ updateOne: { filter: { _id: j._id }, update: { $set: { description: clean } } } });
          fixed++;
        }
      });
      if (ops.length > 0) await col.bulkWrite(ops, { ordered: false });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ total: dirty.length, fixed: fixed, urlsFixed: urlsFixed, locsFixed: locsFixed }) };
    }

    return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Unknown action: ' + action }) };
  } catch (err) {
    console.error('DB function error:', err);
    return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: 'Database error: ' + err.message }) };
  }
};
