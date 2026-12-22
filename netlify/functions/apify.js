// Apify Bebity LinkedIn Jobs Scraper integration
const APIFY_TOKEN = process.env.APIFY_API_TOKEN;
const ACTOR_ID = 'bebity~linkedin-jobs-scraper';
const COMPANY_ACTOR_ID = 'bebity~linkedin-company-scraper';
const PROFILE_ACTOR_ID = 'bebity~linkedin-premium-actor';
const hdrs = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization' };

// Extract company from LinkedIn headline e.g. "Talent Acquisition at Peraton" -> "Peraton"
function extractCompanyFromHeadline(headline) {
  if (!headline) return '';
  var h = headline.trim();
  var atMatch = h.match(/\bat\s+([A-Z][\w&.,'\- ]+?)(?:\s*[|.\-]|$)/);
  if (atMatch) {
    var c = atMatch[1].trim().replace(/[,.|]+$/, '').trim();
    if (c.length >= 2 && c.length <= 60) return c;
  }
  if (h.indexOf('|') > -1) {
    var parts = h.split('|');
    var last = parts[parts.length - 1].trim();
    if (last.length >= 2 && last.length <= 40 && /^[A-Z]/.test(last) && !/recruiter|engineer|manager|analyst|developer|specialist|consultant|lead|director|officer/i.test(last)) {
      return last;
    }
  }
  return '';
}

// Lightweight JWT decode + validate (no MongoDB dependency)
function validateJwt(event) {
  var authHeader = (event.headers || {}).authorization || (event.headers || {}).Authorization || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  try {
    var payload = JSON.parse(Buffer.from(authHeader.slice(7).split('.')[1].replace(/-/g,'+').replace(/_/g,'/'), 'base64').toString());
    var TENANT_ID = process.env.ENTRA_TENANT_ID || '';
    var CLIENT_ID = process.env.ENTRA_CLIENT_ID || '';
    if (payload.iss && TENANT_ID && !payload.iss.includes(TENANT_ID)) return { error: 'Invalid token issuer' };
    if (payload.aud && CLIENT_ID && payload.aud !== CLIENT_ID) return { error: 'Invalid token audience' };
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return { error: 'Token expired' };
    return { email: (payload.preferred_username || payload.email || '').toLowerCase(), name: payload.name || '' };
  } catch (e) { return null; }
}


// #663: a phone number is accepted only when it looks like one AND (when the resume text is available)
// the same digit sequence actually appears in the document. Years, date ranges, zip codes, IDs and
// hallucinated numbers are dropped so the form field stays empty rather than wrong.
function sanePhone(raw, text) {
  var v = String(raw || '').trim();
  if (!v) return '';
  var digits = v.replace(/\D/g, '');
  if (digits.length < 8 || digits.length > 15) return '';
  if (/^(\d)\1+$/.test(digits)) return '';                                 // 0000000000
  if (/^(19|20)\d{2}(19|20)\d{2}$/.test(digits)) return '';                // 2019 2023 (a date range)
  if (/^(19|20)\d{2}[01]\d[0-3]\d$/.test(digits)) return '';              // 20190315 (a date)
  if (!/^\+?[\d\s().-]{8,}$/.test(v)) return '';                          // letters or odd symbols
  if (text) {
    var t = String(text).replace(/\D/g, '');
    var core = digits.slice(-8);                                             // last 8 digits must occur in the document
    if (t.indexOf(core) < 0) return '';
    var ctx = String(text).replace(/[\s().-]/g, '');
    var i = ctx.indexOf(digits.slice(-8)); // crude: ensure not glued inside a longer digit run (e.g. an ID)
    if (i > 0 && /\d/.test(ctx.charAt(i - (digits.length - 8) - 1) || '')) return '';
  }
  return v.replace(/\s{2,}/g, ' ');
}

exports.handler = async function(event) {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: hdrs, body: '' };
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers: hdrs, body: 'Method not allowed' };

  // Validate JWT (reject invalid tokens, allow missing tokens during migration)
  var authResult = validateJwt(event);
  if (authResult && authResult.error) return { statusCode: 401, headers: hdrs, body: JSON.stringify({ error: authResult.error }) };

  // RBAC: check user role from MongoDB (lazy db import — same pattern as processAndSave)
  if (authResult && authResult.email) {
    try {
      var { getDb } = require('./db');
      var authDb = await getDb();
      var authUserDoc = await authDb.collection('users').findOne({ email: authResult.email });
      if (!authUserDoc || authUserDoc.status !== 'active') return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'User not active or not found' }) };
      if (authUserDoc.role === 'viewer' || authUserDoc.role === 'pending') return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Insufficient permissions' }) };
    } catch (dbErr) { /* db unavailable — allow JWT-validated user through */ }
  }

  try {
    var body = JSON.parse(event.body || '{}');
    var action = body.action;
    if (!APIFY_TOKEN) return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: 'APIFY_API_TOKEN not set' }) };

    // ACTION: startSearch - kick off Bebity scraper run
    if (action === 'startSearch') {
      var title = body.title || 'SOC Analyst';
      var location = body.location || 'United States';
      var rows = body.rows || 25;

      // Map datePosted to Bebity publishedAt format
      var publishedAt = '';
      if (body.datePosted === 'day') publishedAt = 'r86400';
      else if (body.datePosted === 'week') publishedAt = 'r604800';
      else if (body.datePosted === 'month' || body.datePosted === 'all') publishedAt = 'r2592000';
      else publishedAt = 'r604800'; // Default: last week

      // Map contractType: C=Contract, F=Full-time, empty=All
      var contractType = '';
      if (body.contractType === 'Contract' || body.contractType === 'C') contractType = 'C';
      else if (body.contractType === 'Full-time' || body.contractType === 'F') contractType = 'F';

      // Build structured input for Bebity LinkedIn Jobs Scraper
      var actorInput = {
        title: title,
        location: location,
        rows: rows,
        publishedAt: publishedAt,
        proxy: {
          useApifyProxy: true,
          apifyProxyGroups: ['RESIDENTIAL']
        }
      };
      if (contractType) actorInput.contractType = contractType;

      var resp = await fetch('https://api.apify.com/v2/acts/' + ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(actorInput)
      });

      if (!resp.ok) {
        var errText = await resp.text();
        return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: 'Apify start failed: ' + errText.slice(0, 300) }) };
      }

      var run = await resp.json();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        runId: run.data.id,
        datasetId: run.data.defaultDatasetId,
        status: run.data.status
      })};
    }

    // ACTION: checkRun - poll run status
    if (action === 'checkRun') {
      var runId = body.runId;
      if (!runId) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'runId required' }) };

      var resp = await fetch('https://api.apify.com/v2/actor-runs/' + runId + '?token=' + APIFY_TOKEN);
      var run = await resp.json();
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        status: run.data.status,
        datasetId: run.data.defaultDatasetId
      })};
    }

    // ACTION: getResults - fetch results from completed run and process
    if (action === 'getResults') {
      var datasetId = body.datasetId;
      if (!datasetId) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'datasetId required' }) };

      var resp = await fetch('https://api.apify.com/v2/datasets/' + datasetId + '/items?token=' + APIFY_TOKEN + '&format=json');
      if (!resp.ok) return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: 'Failed to fetch results' }) };

      var rawJobs = await resp.json();

      // Map Bebity fields to our schema and filter for cybersecurity relevance
      var jobs = rawJobs.filter(function(j) {
        return isCyberRelevant(j.title, j.description);
      }).map(function(j) {
        var desc = (j.description || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        var descHtml = j.descriptionHtml || j.description || '';

        // #273: LinkedIn companyUrl is actually the LinkedIn page, not the website
        var rawCompanyUrl = (j.companyUrl || '').replace(/\?trk=.*$/, '');
        var isLinkedIn = rawCompanyUrl.indexOf('linkedin.com/company') > -1;

        return {
          jobId: (function(){ // #525: never emit a bare 'li_' key — derive a stable id
            if (j.id) return 'li_' + j.id;
            var mu = String(j.jobUrl || j.url || '').match(/jobs\/view\/(\d+)/);
            if (mu) return 'li_' + mu[1];
            var basis = (j.title || '') + '|' + (j.companyName || '') + '|' + (j.location || '');
            var h = 0; for (var hz = 0; hz < basis.length; hz++) { h = ((h << 5) - h + basis.charCodeAt(hz)) | 0; }
            return 'gen_' + Math.abs(h).toString(36);
          })(),
          linkedinJobId: j.id || '',
          title: j.title || '',
          company: j.companyName || '',
          companyUrl: isLinkedIn ? '' : rawCompanyUrl,
          companyLinkedin: isLinkedIn ? rawCompanyUrl : '',
          companyLogo: j.companyLogo || '',
          location: j.location || '',
          description: desc,
          descriptionHtml: descHtml,
          salary: j.salary || '',
          datePosted: j.publishedAt || null,
          contractType: j.contractType || '',
          experienceLevel: j.experienceLevel || '',
          sector: j.sector || '',
          workType: j.workType || '',
          benefits: j.benefits || '',
          applicationsCount: j.applicationsCount || '',
          applyLink: j.applyUrl || j.jobUrl || '',
          jobUrl: j.jobUrl || '',
          posterFullName: j.posterFullName || '',
          posterProfileUrl: j.posterProfileUrl || '',
          source: 'LinkedIn',
          sourceApi: 'apify-bebity'
        };
      });

      // #594: classify engagement model so the live-search table shows it before the DB round-trip
      try { var _ce2 = require('./engagement').classifyEngagement; jobs.forEach(function (j) { var e = _ce2({ title: j.title, description: j.description, jobType: j.jobType, salary: j.salary, source: 'LinkedIn', location: j.location }); j.engagementModel = e.model; j.offshoreOk = e.offshoreOk; j.engagementEvidence = e.evidence; }); } catch (e) {}
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ jobs: jobs, total: jobs.length, rawTotal: rawJobs.length, filtered: rawJobs.length - jobs.length }) };
    }

    // ACTION: processAndSave - process Apify results through extraction pipeline and save to MongoDB
    // ACTION: scrapeCompany - Scrape LinkedIn company page for size/type/website
    if (action === 'scrapeCompany') {
      var linkedinUrl = body.linkedinUrl || '';
      var companyName = body.company || '';

      // Build LinkedIn company URL if not provided
      if (!linkedinUrl && companyName) {
        var slug = companyName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
        linkedinUrl = 'https://www.linkedin.com/company/' + slug + '/';
      }
      if (!linkedinUrl) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No LinkedIn URL or company name provided' }) };

      try {
        // Start the Company Scraper actor
        var resp = await fetch('https://api.apify.com/v2/acts/' + COMPANY_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            urls: [linkedinUrl],
            proxy: { useApifyProxy: true, apifyProxyGroups: ['RESIDENTIAL'] }
          })
        });
        var run = await resp.json();
        if (!run.data || !run.data.id) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Failed to start company scraper', details: run }) };

        var runId = run.data.id;
        var datasetId = run.data.defaultDatasetId;

        // Poll for completion (max 60 seconds)
        var maxPolls = 12, pollCount = 0, status = 'RUNNING';
        while (status === 'RUNNING' || status === 'READY') {
          await new Promise(function(r) { setTimeout(r, 5000); });
          pollCount++;
          var cr = await fetch('https://api.apify.com/v2/actor-runs/' + runId + '?token=' + APIFY_TOKEN);
          var cd = await cr.json();
          status = cd.data ? cd.data.status : 'FAILED';
          datasetId = (cd.data && cd.data.defaultDatasetId) || datasetId;
          if (pollCount >= maxPolls) break;
        }

        if (status !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Company scraper timed out or failed', status: status }) };

        // Fetch results
        var dr = await fetch('https://api.apify.com/v2/datasets/' + datasetId + '/items?token=' + APIFY_TOKEN);
        var items = await dr.json();

        if (!items || !items.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No company data returned' }) };

        var c = items[0];
        // Extract and normalize company data
        var result = {
          found: true,
          name: c.name || c.companyName || companyName,
          size: 0,
          sizeRange: '',
          industry: c.industry || c.sector || '',
          website: c.website || c.websiteUrl || '',
          linkedin: linkedinUrl,
          headquarters: c.headquarters || c.hqLocation || '',
          description: (c.description || '').slice(0, 500),
          specialties: c.specialties || []
        };

        // Parse employee count
        var empCount = c.employeeCount || c.staffCount || c.employeesCount || 0;
        var empRange = c.employeeCountRange || c.staffCountRange || c.companySize || '';
        if (typeof empCount === 'number' && empCount > 0) {
          result.size = empCount;
        } else if (empRange) {
          result.sizeRange = empRange;
          // Parse range like "1,001-5,000" or "1001-5000"
          var rangeMatch = empRange.replace(/,/g, '').match(/(\d+)\s*[-–]\s*(\d+)/);
          if (rangeMatch) result.size = Math.round((parseInt(rangeMatch[1]) + parseInt(rangeMatch[2])) / 2);
          // Handle "10,001+" format
          var plusMatch = empRange.replace(/,/g, '').match(/(\d+)\+/);
          if (plusMatch && !result.size) result.size = parseInt(plusMatch[1]);
        }

        // Map industry to company type
        var ind = (result.industry || '').toLowerCase();
        if (/security|cyber|infosec/i.test(ind)) result.companyType = 'MSSP/MDR';
        else if (/government|defense|military|federal/i.test(ind)) result.companyType = 'Government';
        else if (/consult|advisory|professional\s*services/i.test(ind)) result.companyType = 'IT Consulting';
        else if (/staffing|recruit|talent|employment/i.test(ind)) result.companyType = 'Staffing/Recruiting';
        else result.companyType = 'Enterprise';

        return { statusCode: 200, headers: hdrs, body: JSON.stringify(result) };
      } catch (e) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Company scraper error: ' + e.message }) };
      }
    }

    // ACTION: startProfileScrape - kick off scrape, return runId immediately (no wait)
    // ============ #523 AI-FORMAT A PROFILE SUMMARY ============
    if (action === 'aiFormatText') {
      var FKEY = process.env.ANTHROPIC_API_KEY;
      var ftxt = String(body.text || '').slice(0, 8000);
      if (!FKEY || ftxt.length < 40) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: FKEY ? 'Nothing to format' : 'AI key not configured' }) };
      try {
        var fr = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': FKEY, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 2200, messages: [{ role: 'user', content: 'Reformat this professional profile summary for readability: short paragraphs, bold section headings where natural (**Heading**), bullet lists (- item) for enumerations. PRESERVE all facts and wording as far as possible; remove nothing substantive; add nothing. Output plain text with ** and - markers only.\n\n' + ftxt }] }) });
        if (!fr.ok) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI format failed (' + fr.status + ')' }) };
        var fj = await fr.json();
        var fo = (fj.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('').trim();
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ formatted: fo }) };
      } catch (fe) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: fe.message }) }; }
    }
    // ============ #522 IMPORT A SINGLE LINKEDIN JOB BY URL ============
    if (action === 'startJobUrlImport') {
      var jurl = String(body.url || '').trim();
      var jm = jurl.match(/linkedin\.com\/jobs\/view\/(\d+)/i);
      if (!jm) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'URL must look like linkedin.com/jobs/view/<id>' }) };
      try {
        var juresp = await fetch('https://api.apify.com/v2/acts/' + ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ // #526b: actor schema verified in console — startUrls objects, not urls
            startUrls: [ { url: 'https://www.linkedin.com/jobs/view/' + jm[1] + '/' } ],
            rows: 1, maxRowsPerUrl: 2, easyApply: false, enrichCompany: false, enrichCompanyWebsite: false, under10Applicants: false, publishedAt: 'r2592000'
          }) });
        if (!juresp.ok) { var jt = await juresp.text(); return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Could not start job import', detail: jt.slice(0, 200) }) }; }
        var jurun = await juresp.json();
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ started: true, runId: jurun.data.id, datasetId: jurun.data.defaultDatasetId }) };
      } catch (e) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Job import error: ' + e.message }) }; }
    }
    if (action === 'checkJobUrlImport') {
      var jr2 = await fetch('https://api.apify.com/v2/actor-runs/' + body.runId + '?token=' + APIFY_TOKEN);
      var jj2 = await jr2.json(); var jst = jj2.data && jj2.data.status;
      if (jst !== 'SUCCEEDED' && jst !== 'FAILED' && jst !== 'ABORTED' && jst !== 'TIMED-OUT')
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: jst, done: false }) };
      if (jst !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: jst, done: true, error: 'Scraper ' + jst }) };
      var jds = body.datasetId || (jj2.data && jj2.data.defaultDatasetId);
      var jir = await fetch('https://api.apify.com/v2/datasets/' + jds + '/items?token=' + APIFY_TOKEN + '&format=json');
      var jitems = await jir.json(); if (!Array.isArray(jitems)) jitems = [];
      jitems = jitems.filter(function (x) { return x && (x.title || x.description); });
      if (!jitems.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: 'SUCCEEDED', done: true, error: 'No job data returned — the actor may not support direct URLs, or the posting is closed. Paste the JD text instead.' }) };
      var j0 = jitems[0];
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: 'SUCCEEDED', done: true, job: {
        title: j0.title || '', company: j0.companyName || j0.company || '', location: j0.location || '',
        description: String(j0.description || '').slice(0, 12000), salary: j0.salary || '',
        contractType: j0.contractType || '', workType: j0.workType || '', jobUrl: j0.jobUrl || body.url || ''
      } }) };
    }
    // ============ #551 AI OUTREACH DRAFT (client / consultant) ============
    // ============ #640 PARTNER PITCH: company-level outreach to a staffing / consulting firm ============
    // Builds the company's profile from what Business Hunt already knows (reqs, countries, engagement/offshore mix,
    // recruiters, rates), chooses the angle, and has Haiku write an InMail-length plain pitch plus an HTML email.
    // Cached per company in `partners`; body.force regenerates. partnerStatus logs sent/replied/etc. per company.
    if (action === 'draftPartnerPitch' || action === 'partnerStatus' || action === 'partnerInfo') {
      var { getDb: gdbP } = require('./db');
      var pdb = await gdbP();
      var pCompany = String(body.company || '').replace(/[®™©]/g, '').trim();
      if (!pCompany) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'company required' }) };
      var pKey = pCompany.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().replace(/\b(inc|llc|ltd|limited|corp|corporation|pvt|private|co|company|group|technologies|technology|solutions|consulting|services|global|international|usa|us)\b/g, '').replace(/\s+/g, ' ').trim() || pCompany.toLowerCase();
      var partners = pdb.collection('partners');
      var pDoc = await partners.findOne({ key: pKey });
      var pUser = (authResult && authResult.email) || '';

      if (action === 'partnerStatus') {
        var pst = String(body.status || '').slice(0, 30), pnote = String(body.note || '').slice(0, 500), pch = String(body.channel || '').slice(0, 20);
        await partners.updateOne({ key: pKey }, { $set: { key: pKey, company: pCompany, status: pst, statusAt: new Date(), statusBy: pUser, channel: pch || (pDoc && pDoc.channel) || '' }, $push: { history: { status: pst, note: pnote, channel: pch, by: pUser, at: new Date() } }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ ok: true, status: pst }) };
      }

      // ---- company profile from the jobs collection (180 days) ----
      var pRe = new RegExp('^\\s*' + pCompany.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+') + '\\s*$', 'i');
      var pSince = new Date(Date.now() - 180 * 86400000);
      var pJobs = await pdb.collection('jobs').find({ company: pRe, $or: [{ datePosted: { $gte: pSince } }, { dateScanned: { $gte: pSince } }] })
        .project({ title: 1, titleClean: 1, detectedCountry: 1, location: 1, engagementModel: 1, offshoreOk: 1, workMode: 1, contact: 1, salary: 1, companyType: 1, companySize: 1, datePosted: 1, tools: 1, toolsAI: 1, domain: 1, skills: 1, jobType: 1, applyLink: 1, description: 1 })
        .sort({ datePosted: -1 }).limit(60).toArray();
      // #641: the job open in the popup is the anchor — the pitch references IT, and its JD sets the domain
      var pAnchor = null;
      if (body.jobId) { try { var AOID = require('mongodb').ObjectId; pAnchor = pJobs.find(function (j) { return String(j._id) === String(body.jobId); }) || await pdb.collection('jobs').findOne(/^[0-9a-f]{24}$/i.test(String(body.jobId)) ? { _id: new AOID(String(body.jobId)) } : { jobId: String(body.jobId) }); } catch (ae) {} }
      // #640c: never pitch against a stale posting. Prefer the open job if it is recent; otherwise the company's
      // freshest posting within 45 days; otherwise the newest one, flagged stale so the message refers to it as past.
      var pFreshMs = 45 * 86400000, pNow = Date.now();
      var pIsFresh = function (j) { var d = j && (j.datePosted || j.dateScanned); return d && (pNow - new Date(d).getTime()) <= pFreshMs; };
      if (pAnchor && !pIsFresh(pAnchor)) { var pFresh = pJobs.find(pIsFresh); if (pFresh) pAnchor = pFresh; }
      if (!pAnchor) pAnchor = pJobs[0] || null;
      var pAnchorStale = !!(pAnchor && !pIsFresh(pAnchor));
      // recipient: first named contact on the anchor, else on any posting ("Venkat J Swaroop (https://...)" -> "Venkat")
      var pRecipient = String(body.recipient || '').trim();
      if (!pRecipient) { var pc = String((pAnchor && pAnchor.contact) || (pJobs.find(function (j) { return j.contact && !/see details/i.test(j.contact); }) || {}).contact || ''); var pm = pc.match(/^\s*([A-Za-z][A-Za-z.'-]+)/); if (pm && !/^(hr|talent|recruit|team|careers?)$/i.test(pm[1])) pRecipient = pm[1]; }
      var pExcerpt = function (d) { return String(d || '').replace(/<[^>]+>/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 1600); };
      var tally = function (arr, f) { var t = {}; arr.forEach(function (x) { var v = f(x); if (v) t[v] = (t[v] || 0) + 1; }); return t; };
      var pStats = {
        reqs: pJobs.length, countries: tally(pJobs, function (j) { return j.detectedCountry || ''; }),
        engagement: tally(pJobs, function (j) { return j.engagementModel || 'Unknown'; }), offshore: tally(pJobs, function (j) { return j.offshoreOk || 'unknown'; }),
        workMode: tally(pJobs, function (j) { return j.workMode || ''; }),
        titles: Array.from(new Set(pJobs.map(function (j) { return j.titleClean || j.title || ''; }).filter(Boolean))).slice(0, 6),
        tools: (function () { var t = {}; pJobs.forEach(function (j) { String(j.toolsAI || j.tools || '').split(/,\s*/).forEach(function (x) { x = x.trim(); if (x && !/see details/i.test(x)) t[x] = (t[x] || 0) + 1; }); }); return Object.keys(t).sort(function (a, b) { return t[b] - t[a]; }).slice(0, 12); })(),
        domains: tally(pJobs, function (j) { return j.domain || ''; }),
        contacts: Array.from(new Set(pJobs.map(function (j) { return j.contact; }).filter(function (c) { return c && !/see details/i.test(c); }))).slice(0, 4),
        rates: Array.from(new Set(pJobs.map(function (j) { return j.salary; }).filter(function (r) { return r && !/not disclosed/i.test(r); }))).slice(0, 4),
        companyType: (pJobs.find(function (j) { return j.companyType; }) || {}).companyType || '', companySize: (pJobs.find(function (j) { return j.companySize; }) || {}).companySize || null,
        latest: pJobs[0] ? { title: pJobs[0].titleClean || pJobs[0].title, location: pJobs[0].location, link: pJobs[0].applyLink || '' } : null
      };
      var pEmails = []; pStats.contacts.forEach(function (c) { (String(c).match(/[\w.+-]+@[\w-]+\.[\w.-]+/g) || []).forEach(function (e) { if (pEmails.indexOf(e) < 0) pEmails.push(e); }); });
      var pTotal = pJobs.length || 1, pNo = pStats.offshore.no || 0, pYes = pStats.offshore.yes || 0;
      var pMainCountry = Object.keys(pStats.countries).sort(function (a, b) { return pStats.countries[b] - pStats.countries[a]; })[0] || '';
      var pAngle = pNo / pTotal >= 0.7 ? 'us-sourcing' : ((pYes + (pStats.offshore.unknown || 0)) / pTotal >= 0.6 ? 'india-bench' : 'both');
      if (pStats.companySize && pStats.companySize >= 5000) pAngle += '+large';
      if (/india/i.test(pMainCountry)) pAngle = 'india-domestic';

      if (action === 'partnerInfo') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ stats: pStats, angle: pAngle, emails: pEmails, partner: pDoc ? { status: pDoc.status, statusAt: pDoc.statusAt, channel: pDoc.channel, history: (pDoc.history || []).slice(-5) } : null }) };

      var pAnchorDomain = (pAnchor && pAnchor.domain) || 'other';
      if (pDoc && pDoc.pitch && pDoc.pitch.body && !body.force && (!pDoc.pitch.domain || pDoc.pitch.domain === pAnchorDomain) && !(pDoc.pitch.stale && !pAnchorStale)) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ subject: pDoc.pitch.subject, body: pDoc.pitch.body, html: pDoc.pitch.html, cached: true, angle: pDoc.pitch.angle, stats: pStats, emails: pEmails, partner: { status: pDoc.status, statusAt: pDoc.statusAt, channel: pDoc.channel } }) };
      }
      var PKEY2 = process.env.ANTHROPIC_API_KEY;
      if (!PKEY2) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI key not configured' }) };
      var ANGLE_TEXT = {
        'us-sourcing': 'Most of their seats are US-only (on-site/hybrid, local, clearance or work-authorisation restricted). Lead with: we source and technically screen US-BASED candidates for their open security reqs; they keep the client, the paperwork and the W2/C2C; we are paid only when someone starts (flat placement fee or small hourly override). Mention the India-based bench only as a secondary line for any remote seats.',
        'india-bench': 'Most of their seats are remote or do not restrict location. Lead with: screened India-based SOC/SIEM/cloud-security consultants (Splunk, Microsoft Sentinel, SOAR, threat hunting, detection engineering) working on the client\'s hours, two or three verified profiles within 72 hours; mention US-based sourcing for any on-site seats as a secondary line.',
        'both': 'Their seats are mixed. Offer both in one short paragraph: US-based candidates for US-only seats, India-based consultants for remote seats, each with a written technical screen; paid only on placement.',
        'india-domestic': 'This is an India-based firm hiring in India. Keep it short: we have screened SOC/SIEM consultants available for contract work and can also supply for their overseas clients on US/UK hours; ask what rate bands they work with.'
      };
      var pLarge = /\+large/.test(pAngle);
      var pAngleKey = pAngle.replace('+large', '');
      var pDomains = Object.keys(pStats.domains || {}).sort(function (a, b) { return pStats.domains[b] - pStats.domains[a]; }).slice(0, 3);
      var pPrompt = 'You write business-development outreach for Sunil Shilimkar, Business Head, SecVision Technologies LLP (Pune, India). SecVision is a cybersecurity services company (SOC services, cloud security, security architecture; leadership with 18+ years, Microsoft Cybersecurity Architect Expert, two US patents in malware protection). It sources and technically screens cybersecurity talent across ALL security specialities — cloud security and security architecture (AWS, Azure, GCP), detection engineering and SIEM (Splunk, Sentinel), SOC operations, IAM/PAM, AppSec/DevSecOps, GRC, network security, vulnerability management, threat intelligence, incident response, data security — using its own job-intelligence and matching platform (patent pending). '
        + 'CAPABILITY STATEMENT RULE: describe what we supply IN THE RECIPIENT\'S DOMAIN, inferred from their postings (domains: ' + (pDomains.join(', ') || 'unknown') + '; technologies they ask for: ' + (pStats.tools.slice(0, 10).join(', ') || 'n/a') + '). Name 3-5 of THEIR technologies back to them (e.g. for an AWS Security Lake / OCSF / CloudWatch posting, talk about AWS security data architecture and detection pipelines — not SOC analysts). Mention SOC/SIEM analysts ONLY if their postings are SOC/SIEM roles. Never paste a generic list of our services. '
        + 'Write a PARTNER PITCH to the company described below — a staffing / IT consulting firm that posts cybersecurity contract roles. The recipient is a recruiter or owner there.\n'
        + 'ANGLE: ' + ANGLE_TEXT[pAngleKey] + (pLarge ? ' This is a very large firm: keep it to 90-120 words, recruiter-to-recruiter tone, no mention of fees in the first message — just offer screened candidates for a specific req and ask who handles vendor/sourcing partners.' : ' Length 140-190 words for the plain version.') + '\n'
        + 'RULES: open by referencing ONE of their postings by title (and city if present) so it is clearly not a mass mail' + (pAnchorStale ? ' — BUT the anchor posting is more than 45 days old: refer to it in the past tense as part of a pattern ("the Cyber Security Analyst roles you have posted in recent months") and do NOT offer candidates for that specific seat or describe it as current' : '') + '; never claim they said anything; no superlatives, no "I hope this finds you well"; one clear ask at the end (a 15-minute call or three live reqs to pilot); British/Indian business English, plain, specific. Promise "two or three screened profiles within 72 hours" — never 24 or 48. We SOURCE and SCREEN candidates for the recipient to place — never write "we place"; the recipient keeps the client, the paperwork and the W2/C2C. Greeting: ' + (pRecipient ? '"Hi ' + pRecipient.replace(/"/g, '') + ',"' : '"Hi there,"') + '. Do not mention the stats numerically (no "you posted 7 jobs"); use them only to choose emphasis.\n'
        + 'OUTPUT exactly in this format:\nSUBJECT: <subject under 70 characters>\n---PLAIN---\n<plain-text version suitable for a LinkedIn InMail; paragraphs separated by blank lines; end with the signature block exactly:\nBest regards,\nSunil Shilimkar\nBusiness Head | SecVision Technologies LLP | Pune | India\nsunil@secvisiontech.com | +91-9822500435>\n---HTML---\n<the same message as a complete HTML email body starting at a wrapper <div>, inline CSS only, font-family Arial, 14px, a thin #0E7490 header line reading "SecVision Technologies"; signature with sunil@secvisiontech.com as a mailto link and secvisiontech.com linked to https://secvisiontech.com/>\n'
        + 'ANCHOR POSTING (' + (pAnchorStale ? 'STALE — past-tense reference only' : 'recent — open with this one') + '): ' + JSON.stringify(pAnchor ? { postedDaysAgo: Math.round((pNow - new Date(pAnchor.datePosted || pAnchor.dateScanned || pNow).getTime()) / 86400000), title: pAnchor.titleClean || pAnchor.title, location: pAnchor.location, country: pAnchor.detectedCountry, remote: pAnchor.workMode || pAnchor.remote, tools: pAnchor.toolsAI || pAnchor.tools, domain: pAnchor.domain, jdExcerpt: pExcerpt(pAnchor.description) } : null) + '\n'
        + 'COMPANY DATA (JSON): ' + JSON.stringify({ company: pCompany, companyType: pStats.companyType, companySize: pStats.companySize, mainCountry: pMainCountry, countries: pStats.countries, recentTitles: pStats.titles, domains: pStats.domains, toolsTheyAskFor: pStats.tools, engagementMix: pStats.engagement, offshoreMix: pStats.offshore, workModeMix: pStats.workMode, ratesSeen: pStats.rates, namedRecruiters: pStats.contacts, recipientFirstName: pRecipient });
      var pOut = '';
      try {
        var prr = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': PKEY2, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 2000, temperature: 0.4, messages: [{ role: 'user', content: pPrompt }] }) });
        if (!prr.ok) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI draft failed (' + prr.status + ')' }) };
        pOut = ((await prr.json()).content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('').trim();
      } catch (pe) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI draft failed: ' + pe.message }) }; }
      var pSubj = (pOut.match(/^SUBJECT:\s*(.+)$/m) || [])[1] || ('Screened cybersecurity candidates for ' + pCompany + ' — pay only on placement');
      var pPlain = ((pOut.split(/---PLAIN---/)[1] || '').split(/---HTML---/)[0] || '').trim();
      var pHtml = (pOut.split(/---HTML---/)[1] || '').replace(/^```(?:html)?\s*/i, '').replace(/```\s*$/, '').trim();
      if (!pPlain) pPlain = pOut.replace(/^SUBJECT:.*$/m, '').replace(/---HTML---[\s\S]*$/, '').trim();
      if (!pHtml) pHtml = '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#1F2937">' + pPlain.split(/\n{2,}/).map(function (para) { return '<p>' + para.replace(/\n/g, '<br>') + '</p>'; }).join('') + '</div>';
      await partners.updateOne({ key: pKey }, { $set: { key: pKey, company: pCompany, stats: pStats, pitch: { subject: pSubj.trim(), body: pPlain, html: pHtml, angle: pAngle, domain: pAnchorDomain, stale: pAnchorStale, recipient: pRecipient, anchorJobId: pAnchor ? String(pAnchor._id) : '', at: new Date(), by: pUser } }, $setOnInsert: { createdAt: new Date(), status: 'drafted' } }, { upsert: true });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ subject: pSubj.trim(), body: pPlain, html: pHtml, cached: false, angle: pAngle, stale: pAnchorStale, anchorTitle: pAnchor ? (pAnchor.titleClean || pAnchor.title) : '', recipient: pRecipient, stats: pStats, emails: pEmails, partner: pDoc ? { status: pDoc.status, statusAt: pDoc.statusAt, channel: pDoc.channel } : { status: 'drafted' } }) };
    }

    if (action === 'draftOutreach') {
      var OKEY = process.env.ANTHROPIC_API_KEY;
      if (!OKEY) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI key not configured' }) };
      var oj = body.job || {}, op = body.profile || {}, kind = body.kind === 'consultant' ? 'consultant' : 'client';
      // #552/#554: one AI generation per job per kind, cached on the job document (jobId or _id)
      var { getDb: gdbO } = require('./db');
      var odb = await gdbO();
      var oField = kind === 'client' ? 'outreachClient' : 'outreachConsultant';
      var oQuery = null;
      if (oj.jobId) {
        oQuery = { jobId: oj.jobId };
        if (/^[0-9a-f]{24}$/i.test(String(oj.jobId))) { try { var OID = require('mongodb').ObjectId; oQuery = { $or: [{ jobId: oj.jobId }, { _id: new OID(String(oj.jobId)) }] }; } catch (qe) {} }
      }
      var ojDoc = oQuery ? await odb.collection('jobs').findOne(oQuery, { projection: { _id: 1, outreachClient: 1, outreachConsultant: 1 } }) : null;
      var isC2H = false; try { isC2H = !!oj.contractToHire || require('./engagement').isContractToHire((oj.title || '') + ' ' + (oj.description || '')); } catch (ce) {}   // #702
      // #714: a posting that cannot be delivered from offshore (residency / citizenship / work-in-country requirement,
      // country-limited, contract-to-hire) gets the local-consultant offer only - never the India option or question
      var localOnly = isC2H || String(oj.offshoreOk || '').toLowerCase() === 'no' || oj.usOnly === true;
      if (!localOnly) { try { var rr714 = require('./engagement').recheckSavedJob(oj); if (rr714 && rr714.set && rr714.set.offshoreOk === 'no') localOnly = true; } catch (re714) {} }
      var OV = kind === 'client' ? 7 : 3 + (isC2H ? 1 : 0);   // older drafts are regenerated once
      if (ojDoc && ojDoc[oField] && ojDoc[oField].body && !body.force && (ojDoc[oField].v || 1) >= OV) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ subject: ojDoc[oField].subject, html: ojDoc[oField].html, body: ojDoc[oField].body, cached: true, localFee: ojDoc[oField].localFee || 0 }) };
      }
      var jobUS = /united states|usa/i.test(String(oj.detectedCountry || oj.country || ''));
      var consIndia = /india/i.test(String(op.country || ''));
      // #653: only ask about time-zone overlap when the consultant is in a different country from the seat;
      // for a same-country on-site/hybrid seat ask about on-site availability at the location instead.
      var _jc = String(oj.detectedCountry || oj.country || '').toLowerCase().replace(/^(usa|us|united states of america)$/, 'united states');
      var _cc = String(op.country || '').toLowerCase().replace(/^(usa|us|united states of america)$/, 'united states');
      var sameCountry = !!(_jc && _cc && (_jc === _cc || _jc.indexOf(_cc) >= 0 || _cc.indexOf(_jc) >= 0));
      var wmO = String(oj.workMode || '').toLowerCase();
      var tzQuestion = sameCountry
        ? ((wmO === 'onsite' || wmO === 'hybrid') ? 'availability to work ' + wmO + ' at ' + (oj.location || 'the client location') + ';' : '')
        : (jobUS ? 'flexibility for US-hours overlap (for India-based consultants: evening/night shift IST);' : 'flexibility for working-hours overlap with the client timezone;');
      // #712: how the client is described to a consultant - never as a staffing / recruiting company
      var clientLabel = (function () {
        var ctry = String(oj.detectedCountry || oj.country || '').trim(); if (/^unknown$/i.test(ctry)) ctry = '';
        var ind = String(oj.industry || oj.companyIndustry || '').trim(), typ = String(oj.companyType || '').trim();
        var hide = /staffing|recruit|talent|employment|human resources|outsourc|consult/i;
        var what = (ind && !hide.test(ind) && !/^(see details|unknown|n\/a)$/i.test(ind) && ind.length <= 40) ? ind.toLowerCase() + ' company' : 'client';
        if (what === 'client' && typ && !hide.test(typ) && !/^(see details|unknown|n\/a|direct|end client)$/i.test(typ) && typ.length <= 30) what = typ.toLowerCase() + ' client';
        return (ctry ? ctry + '-based ' : 'our ') + what;
      })();
      // #701: one-time fee for finding a consultant in the client's own country - USD 500 to 1,000 by seniority,
      // experience and certification / compliance requirements
      var localFee = (function () {
        var has = function (v) { return v && String(v).trim() && !/^(see details|not specified|n\/a)$/i.test(String(v).trim()); };
        var yrs = parseInt(String(oj.experience || '').replace(/[^\d]/g, '').slice(0, 2)) || 0, f = 500;
        if (/\b(senior|sr\.?|lead|principal|architect|manager|head|director|staff)\b/i.test(String(oj.title || '')) || yrs >= 8) f += 200; else if (yrs >= 5) f += 100;
        if (has(oj.certifications)) f += 150;
        if (has(oj.compliance)) f += 150;
        return Math.min(1000, Math.max(500, Math.round(f / 50) * 50));
      })();
      var jobCountry = String(oj.detectedCountry || oj.country || '').trim(); if (!jobCountry || /^unknown$/i.test(jobCountry)) jobCountry = 'your country';
      var TWO = '(c) TWO WAYS WE CAN HELP. The email must make clear that we can help whichever way the client needs, and present the options as two short labelled items (bold labels), in this order. OPTION 1, label "Option 1 - Remote consultant from India": include it ONLY when the work mode in the data is Remote or unknown' + (localOnly ? ' - BUT this posting cannot be delivered from outside ' + jobCountry + ', so OMIT Option 1 completely here, never mention India, offshore or remote delivery from another country, do not number the options and do not write "two ways"' : '') + '. Say: a certified, technically screened consultant delivering remotely from India with agreed working-hours overlap to the client business hours, engaged on contract through SecVision. OPTION 2, label "Option 2 - Consultant based in ' + jobCountry + '": always include it. Say: if you need an engineer resident in ' + jobCountry + ', we find and technically screen a suitable consultant there and introduce them to you; you engage them directly; our charge is a one-time fee of USD ' + localFee + ' (plus applicable taxes) for this role - write the fee exactly as "USD ' + localFee + ' (plus applicable taxes)", payable only when the consultant you select starts, with no ongoing margin. If the work mode in the data is On-site or Hybrid: OMIT Option 1 completely, never mention India or remote delivery, do not number the options, and present only the local-consultant offer (same wording, same fee) for the stated location and mode. Never change the fee figure and never quote a range. ' + (isC2H ? 'This role is CONTRACT-TO-HIRE: say in one short sentence that because you intend to convert the consultant to a permanent employee, we would find and screen a consultant resident in ' + jobCountry + ' who is open to permanent conversion. Do not ask whether remote delivery from India is acceptable. ' : (localOnly ? 'This posting REQUIRES a consultant based in ' + jobCountry + ' (for example residency, citizenship, work authorization or work-location wording in the posting): acknowledge that requirement in one short sentence using only what the posting itself states, and say we would find and screen a consultant resident in ' + jobCountry + ' who meets it. Do not ask whether remote delivery from India is acceptable, and do not ask about working-hours or time-zone overlap. ' : ''));
      var SIG = 'Signature block, exactly these lines: "Sunil Shilimkar"; "Business Head | SecVision Technologies LLP | Pune | India"; then "sunil@secvisiontech.com | secvisiontech.com" where sunil@secvisiontech.com is a mailto: hyperlink (href mailto:sunil@secvisiontech.com) and secvisiontech.com is a hyperlink to https://secvisiontech.com/ - each linked to its OWN target, never cross-linked (both colored #0E7490). Nothing after these lines - no separate Pune, India line.';
      var STYLE = 'OUTPUT FORMAT: first line "SUBJECT: <subject>". Then a complete HTML email body (no <html>/<head>, start at a wrapper <div>) with inline CSS only: font-family Arial/Helvetica; a header line with "SecVision Technologies" in bold color #0E7490; the requirement as a bordered table (th left-aligned #F0F9FF background, 1px #CBD5E1 borders, compact padding) with ONLY populated fields; short paragraphs; numbered questions as an <ol>. Professional, concise. After the HTML, output a line "---PLAIN---" followed by the same email as clean plain text, where every table row becomes one line in the form "Label: value" (a colon and one space after the label, no padding, no tabs) and numbered questions are "1. ..." lines.';
      // #715: local-only postings (not offshoreable) get their own, simpler rule - one offer, no option labels
      if (localOnly) {
        TWO = '(c) HOW WE CAN HELP - ONE OFFER ONLY. This posting needs a consultant based in ' + jobCountry + ', so there is exactly one offer and NO options: never write "Option 1", "Option 2", "two ways", India, offshore, or remote delivery from another country. After the requirement table write a short bold heading "How we can help" and under it ONE paragraph of two or three sentences, as statements (never starting with "If you need"): first acknowledge the requirement in the posting\'s own terms' + (isC2H ? ' (a contract-to-hire role where you intend to convert the consultant to a permanent employee)' : ' (for example residency, citizenship, work authorization or work-within-the-country wording - use only what the posting states)') + '; then say that we find and technically screen a consultant resident in ' + jobCountry + ' who meets it' + (isC2H ? ' and is open to permanent conversion' : '') + ', and introduce them to you; you engage them directly. Then state the charge exactly once: "Our charge is a one-time fee of USD ' + localFee + ' (plus applicable taxes), payable only when the consultant you select starts, with no ongoing margin." Never change the fee figure and never quote a range. Do not repeat the offer anywhere else in the email, and do not mention the consultant-screening offer in the opening paragraph. ';
      }
      var QBASIS = jobUS ? ' and the engagement basis, written exactly as "C2C, 1099 or W-2" (these are three different structures - never write "C2C (1099)")' : '';
      var QRULE = localOnly
        ? '(d) Ask numbered clarification questions ONLY for genuinely missing items among: the offered hourly rate or budget' + QBASIS + '; the contract duration and expected start date' + ((wmO === 'onsite' || wmO === 'hybrid') ? '; how many days per week on site are expected (only when the posting does not state it)' : '') + '. Do NOT ask about working hours, shift or time-zone overlap, and do NOT ask which option suits them. '
        : '(d) Ask numbered clarification questions ONLY for genuinely missing items among: offered hourly rate' + QBASIS + ', working-hours/shift overlap, contract duration and start date; and ALWAYS one question asking which option suits them (when both options are offered: whether remote delivery from India is acceptable or an engineer resident in ' + jobCountry + ' is needed; when the mode is On-site or Hybrid and not stated: how many days per week on site are expected). ';
      var ORDER = 'ORDER OF THE EMAIL - include every part, in this order, none skipped: 1) the greeting lines; 2) one opening sentence that we came across the requirement; 3) the Reference line with the posting link (when a jobUrl is given); 4) the requirement table (Role, Company, Work Mode, Location, Key Tools and Skills, Certifications - only rows the data supports); 5) ' + (localOnly ? 'the "How we can help" paragraph' : 'the options') + '; 6) the numbered questions; 7) the closing lines; 8) the signature. ';
      var oPrompt = kind === 'client'
        ? 'Write a professional business email from Sunil Shilimkar, Business Head, SecVision Technologies LLP (Pune-based cybersecurity services company; leadership: Microsoft Certified Cybersecurity Architect Expert, 18+ years, 2 US patents; clients in USA/Europe) to the company that posted this staffing requirement. IMPORTANT CONTEXT RULES: (a0) If the data has a jobUrl, add immediately BEFORE the requirement table one short line: Reference - we are writing regarding your posting at <a href=THE_URL>the original job posting</a> (hyperlink it, color #0E7490) so the client knows which posting this email concerns; omit when no jobUrl. (a) We CAME ACROSS this posted requirement ourselves (we were not sent it) - open accordingly, e.g. "We came across your <role> requirement and it aligns closely with the consultants we place." Never thank them for sharing it. (b) Greeting: "Hello Hiring Team (' + (oj.company || 'Team') + ')," followed on the next line by "Greetings !!" - short, no "Dear Hiring Manager at...". ' + TWO + '' + QRULE + ORDER + 'NEVER assert that we already have matching/qualified candidates on hand - use conditional sourcing language only (for example: we could identify qualified candidates with the required skills; our network covers consultants with this profile). Keep the whole email short. Then: one line offering matched consultant profiles once details are confirmed; one warm line about building a long-term partnership with ' + (oj.company || 'the company') + '. ' + SIG + ' ' + STYLE + ' JOB DATA: '
        : 'Write a professional, warm outreach email from Sunil Shilimkar, Business Head, SecVision Technologies LLP to a security consultant about a live contract requirement. Greeting: exactly "Hello {{FirstName}}," (keep the literal placeholder {{FirstName}} - substituted per consultant later) followed on the next line by "Greetings !!". Describe SecVision only as "a staffing and consulting firm" - NEVER as a recruitment, recruiting or recruiter firm or agency, and never use the words recruitment, recruiting or recruiter anywhere in the email. Frame SecVision as placing security consultants on contract engagements with clients in the REGION of this job (derive from the job country: e.g. North America, Australia, the UK, Europe, Asia-Pacific) - never say US/EU unless the job is there. Do NOT name the client company anywhere; refer to it only as exactly ' + JSON.stringify(clientLabel) + ' (with "a" or "an" in front where grammar needs it). NEVER describe the client as a staffing, recruiting, recruitment, talent or consulting company, even if the data says so. Describe THIS requirement by its actual work mode from the data (workMode: remote / hybrid / onsite) and location - say "remote" ONLY if workMode is remote; for onsite or hybrid say so plainly and name the location. Never state or hint at the client rate, salary or budget (the consultant\'s rate is agreed separately). Include: one-line intro; the requirement table with Job ID as the FIRST row (value exactly: ' + JSON.stringify(String(oj.jobId || '')) + ' - include verbatim so future correspondence can reference it), ' + (isC2H ? 'then a row labelled Engagement with the value: <contract duration from the data, if any> contract-to-hire - the client intends to convert the consultant to a permanent employee after the contract period; ' : '') + 'then Role, Client (value exactly ' + JSON.stringify(clientLabel.replace(/^our /, 'Our ')) + ', never the name), Location and work mode, Technology, Skills, Experience, Certifications, Compliance - only populated fields, skip See-details values; numbered questions: current availability - specifically when their current engagement ends or from when they can start (contractors rarely have a formal notice period, so ask it that way); expected rate (USD/hr, contract), phrased as: if not already shared with us;' + (isC2H ? ' whether they are open to conversion to a permanent role with the client after the contract period, and their work authorization in the job country;' : '') + ' ' + tzQuestion + ' then close with exactly two short points in plain words: there are no fees to the consultant at any stage; and each engagement is a dedicated, full-time commitment for its duration. Do NOT use the words exclusive/non-exclusive/lock-in, and do NOT say they are free to take other work. ' + SIG + ' ' + STYLE + ' JOB DATA: ';
      var oData = JSON.stringify({ job: { title: oj.title, company: kind === 'consultant' ? undefined : oj.company, companyType: oj.companyType || '', industry: oj.industry || '', tools: oj.tools, skills: oj.skills, experience: oj.experience, certifications: oj.certifications, compliance: oj.compliance, location: oj.location, remote: oj.remote, workMode: oj.workMode || '', salary: kind === 'consultant' ? undefined : oj.salary, jobUrl: oj.jobUrl || oj.applyLink || '', duration: oj.contractDuration, country: oj.detectedCountry || oj.country, description_hints: String(oj.description || '').slice(0, 1200) }, consultant: kind === 'consultant' ? { name: op.name, country: op.country, rate: op.rateExpectation || '' } : undefined });
      try {
        var orr = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': OKEY, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 2400, messages: [{ role: 'user', content: oPrompt + oData + '\n\nAlso output a subject line as the FIRST line prefixed "SUBJECT: ".' }] }) });
        if (!orr.ok) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI draft failed (' + orr.status + ')' }) };
        var oout = ((await orr.json()).content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('').trim();
        var subj = '', htmlB = '', plainB = '';
        var sm = oout.match(/^SUBJECT:\s*(.+)$/m);
        if (sm) { subj = sm[1].trim(); oout = oout.replace(/^SUBJECT:.*$/m, '').trim(); }
        var parts = oout.split(/---PLAIN---/);
        htmlB = (parts[0] || '').trim();
        plainB = (parts[1] || '').trim();
        if (!plainB) {   // #662: derive a readable plain version — table rows become "Label: value" lines
          plainB = htmlB
            .replace(/<\/(tr|p|div|li|h\d|ol|ul)>/gi, '\n')
            .replace(/<th[^>]*>\s*([\s\S]*?)\s*<\/th>\s*<td[^>]*>/gi, function (_, l) { return l.replace(/<[^>]+>/g, '').trim().replace(/:?$/, ': '); })
            .replace(/<br\s*\/?>/gi, '\n').replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
            .replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
        }
        plainB = plainB.replace(/^([A-Za-z][A-Za-z /&()-]{1,40}?)\s{2,}(?=\S)/gm, '$1: ');   // "Job ID    6ab…" → "Job ID: 6ab…"
        // #730: the Client row of a consultant message is set here, not left to the AI, which sometimes shortened
        // "United States-based client" to "United States"
        if (kind === 'consultant') {
          var cl730 = clientLabel.replace(/^our /, 'Our ');
          var esc730 = cl730.replace(/&/g, '&amp;').replace(/</g, '&lt;');
          htmlB = htmlB.replace(/(<t[dh][^>]*>\s*(?:<(?:b|strong)[^>]*>)?\s*Client\s*:?\s*(?:<\/(?:b|strong)>)?\s*<\/t[dh]>\s*<td[^>]*>)([\s\S]*?)(<\/td>)/i, function (m0, a1, v, z) { return a1 + esc730 + z; });
          htmlB = htmlB.replace(/((?:<(?:b|strong)[^>]*>)\s*Client\s*:?\s*(?:<\/(?:b|strong)>)\s*:?\s*)([^<\n]{1,80})/i, function (m0, a1) { return a1 + esc730; });
          plainB = plainB.replace(/^(\s*Client\s*:\s*).*$/im, function (m0, a1) { return a1 + cl730; });
        }
        var persistedOK = false;
        try {
          if (ojDoc && ojDoc._id) { var ur = await odb.collection('jobs').updateOne({ _id: ojDoc._id }, { $set: { [oField]: { subject: subj, html: htmlB, body: plainB, at: new Date(), v: OV, localFee: kind === 'client' ? localFee : 0 } } }); persistedOK = ur.matchedCount > 0; }
          else if (oQuery) { var ur2 = await odb.collection('jobs').updateOne(oQuery, { $set: { [oField]: { subject: subj, html: htmlB, body: plainB, at: new Date(), v: OV, localFee: kind === 'client' ? localFee : 0 } } }); persistedOK = ur2.matchedCount > 0; }
        } catch (pe) {}
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ subject: subj, html: htmlB, body: plainB, cached: false, persisted: persistedOK, localFee: kind === 'client' ? localFee : 0 }) };
      } catch (oe) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: oe.message }) }; }
    }
    // ============ #544 PARSE RESUME / PROFILE PDF -> enrichment fields ============
    if (action === 'parseResume') {
      var RKEY = process.env.ANTHROPIC_API_KEY;
      if (!RKEY) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI key not configured' }) };
      var rTxt = String(body.text || '').slice(0, 24000);
      if (!rTxt && body.docxBase64) {
        try { var mmr = require('mammoth'); var rd = await mmr.extractRawText({ buffer: Buffer.from(body.docxBase64, 'base64') }); rTxt = String(rd.value || '').slice(0, 24000); }
        catch (rme) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Could not read the Word document: ' + rme.message }) }; }
      }
      if (!rTxt && !body.pdfBase64) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Provide a PDF or Word resume' }) };
      var rInstr = 'Extract from this resume / freelancer profile document into STRICT JSON (no prose): {"name":string,"role":string (current/primary title),"company":string (current or most recent employer; empty for independent freelancers),"location":string (city, state),"country":string,"email":string,"phone":string,"linkedinUrl":string,"yearsExperience":number (total professional years; 0 if unstated),"skills":array (technical skills and tools, e.g. Splunk, Microsoft Sentinel, Python, AWS),"certifications":array (e.g. OSCP, CISSP, Splunk Core Certified),"compliance":array (frameworks/standards, e.g. ISO 27001, PCI DSS, NIST),"employment":array of {"title","company","duration"} (most recent 5),"summary":string (max 1500 chars, the professional overview)}. NEVER invent - empty/0 when not in the document.';
      var rContent = body.pdfBase64
        ? [{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: body.pdfBase64 } }, { type: 'text', text: rInstr }]
        : [{ type: 'text', text: rInstr + '\n\nDOCUMENT:\n' + rTxt }];
      try {
        var rr2 = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': RKEY, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 3000, messages: [{ role: 'user', content: rContent }] }) });
        if (!rr2.ok) { var rt2 = await rr2.text(); return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI parse failed (' + rr2.status + ')', detail: rt2.slice(0, 180) }) }; }
        var rj2 = await rr2.json();
        var rTxtOut = (rj2.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('');
        var rm2 = rTxtOut.match(/\{[\s\S]*\}/);
        if (!rm2) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI returned no JSON' }) };
        var parsedR = JSON.parse(rm2[0]);
        // #663: only keep a phone number we are confident in — otherwise leave the field empty for the user to fill
        parsedR.phone = sanePhone(parsedR.phone, rTxt);
        if (parsedR.email && !/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(String(parsedR.email).trim())) parsedR.email = '';
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ parsed: parsedR }) };
      } catch (re2) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Resume parse error: ' + re2.message }) }; }
    }
    // ============ #526 FETCH ANY PUBLIC JOB-PAGE URL -> text -> same AI parse ============
    if (action === 'parseJDFromUrl') {
      var gu = String(body.url || '').trim();
      if (!/^https?:\/\//i.test(gu)) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Enter a full http(s) URL' }) };
      try {
        var gr = await fetch(gu, { headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', 'Accept': 'text/html,application/xhtml+xml' }, redirect: 'follow' });
        if (!gr.ok) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Page returned ' + gr.status + ' — paste the JD text instead.' }) };
        var gh = await gr.text();
        gh = gh.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s{2,}/g, ' ').trim();
        if (gh.length < 200) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'The page rendered too little readable text (likely a JavaScript-only page). Copy the JD text from the page and paste it instead.' }) };
        body.text = gh.slice(0, 24000); body.pdfBase64 = null; body.docxBase64 = null;
        // fall through to parseJD below by rewriting the action
      } catch (ge) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Could not fetch the page (' + ge.message + ') — paste the JD text instead.' }) }; }
      action = 'parseJD';
    }
    // ============ #521 PARSE JD (text or PDF) -> structured requirement fields ============
    if (action === 'parseJD') {
      var PKEY = process.env.ANTHROPIC_API_KEY;
      if (!PKEY) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI key not configured' }) };
      var jdText = String(body.text || '').slice(0, 24000);
      var jdPdf = body.pdfBase64 || null;
      // #521b: .docx accepted too — extract its text server-side (mammoth), then treat as text
      if (!jdText && body.docxBase64) {
        try {
          var mammoth = require('mammoth');
          var dres = await mammoth.extractRawText({ buffer: Buffer.from(body.docxBase64, 'base64') });
          jdText = String(dres.value || '').slice(0, 24000);
        } catch (me) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Could not read the Word document: ' + me.message }) }; }
      }
      if (!jdText && !jdPdf) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Provide JD text, a PDF, or a Word (.docx) file' }) };
      var instr = 'Extract the following from this job description / requirement into STRICT JSON (no prose, no markdown): {"title":string, "client":string (hiring company or via-partner/MSP if named), "location":string, "country":string (one of USA, UK, India, Canada, EU, or the stated country), "work_mode":"Remote"|"Hybrid"|"On-site", "rate":string (as stated, e.g. "$40-50/hr C2C"; empty if not stated), "duration":string (contract length as stated; empty if not stated), "openings":number (0 if not stated), "shift":string (working hours / timezone overlap as stated; empty if not stated), "skills_required":array of strings (hard skills/tools explicitly required), "description":string (the requirement body, cleaned of email headers/footers, max 4000 chars)}. NEVER invent values '+String.fromCharCode(8212)+' leave fields empty/0 when the document does not state them.';
      var content = jdPdf
        ? [{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: jdPdf } }, { type: 'text', text: instr }]
        : [{ type: 'text', text: instr + '\n\nDOCUMENT:\n' + jdText }];
      try {
        var pr2 = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-api-key': PKEY, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 3000, messages: [{ role: 'user', content: content }] }) });
        if (!pr2.ok) { var pt2 = await pr2.text(); return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI parse failed (' + pr2.status + ')', detail: pt2.slice(0, 200) }) }; }
        var pj2 = await pr2.json();
        var ptxt = (pj2.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('');
        var pm = ptxt.match(/\{[\s\S]*\}/);
        if (!pm) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'AI returned no JSON' }) };
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ parsed: JSON.parse(pm[0]) }) };
      } catch (e) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Parse error: ' + e.message }) }; }
    }
    // ============ #517 LINKEDIN TALENT HARVEST (bebity search mode -> pending cache) ============
    if (action === 'startLinkedInHarvest') {
      var lkw = (body.keywords || []).map(function (k) { return String(k).trim(); }).filter(Boolean);
      var lCountry = String(body.country || 'india').trim().toLowerCase();
      var lCount = Math.min(Math.max(parseInt(body.count) || 10, 1), 25);
      if (!lkw.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No keywords' }) };
      var LGEO = { 'india': '102713980', 'united states': '103644278', 'usa': '103644278', 'united kingdom': '101165590', 'uk': '101165590', 'canada': '101174742', 'philippines': '103121230' };
      var linput = { action: 'get-profiles', keywords: lkw, limit: lCount, profileFields: ['about','experience','organizations','skills','languages','honors','projects'] };
      if (LGEO[lCountry]) linput.location = [LGEO[lCountry]];
      try {
        var lresp = await fetch('https://api.apify.com/v2/acts/' + PROFILE_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(linput) });
        if (!lresp.ok) { var lt = await lresp.text(); return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Failed to start LinkedIn harvest', apifyResponse: lt.slice(0, 300) }) }; }
        var lrun = await lresp.json();
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ started: true, runId: lrun.data.id, datasetId: lrun.data.defaultDatasetId }) };
      } catch (e) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'LinkedIn harvest error: ' + e.message }) }; }
    }
    if (action === 'checkLinkedInHarvest') {
      var { getDb: gdb3 } = require('./db');
      var ldb = await gdb3();
      var lr = await fetch('https://api.apify.com/v2/actor-runs/' + body.runId + '?token=' + APIFY_TOKEN);
      var lj = await lr.json(); var lst = lj.data && lj.data.status;
      if (lst !== 'SUCCEEDED' && lst !== 'FAILED' && lst !== 'ABORTED' && lst !== 'TIMED-OUT')
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: lst, done: false }) };
      if (lst !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: lst, done: true, error: 'Scraper ' + lst }) };
      var ldsId = body.datasetId || (lj.data && lj.data.defaultDatasetId);
      var lir = await fetch('https://api.apify.com/v2/datasets/' + ldsId + '/items?token=' + APIFY_TOKEN + '&format=json');
      var litems = await lir.json(); if (!Array.isArray(litems)) litems = [];
      var lcol = ldb.collection('consultant_profiles');
      var lrej = {}; (await ldb.collection('sourcing_rejects').find({ source: 'linkedin' }).project({ sourceId: 1 }).toArray()).forEach(function (r) { lrej[r.sourceId] = 1; });
      var lstats = { fetched: litems.length, inserted: 0, updated: 0, skippedRejected: 0, skippedManaged: 0, skippedGhost: 0, skippedCountry: 0, aiEnriched: 0 };
      var wantC = String(body.country || 'india').toLowerCase();
      var isLat = function (sx) { sx = String(sx || ''); return sx && (sx.replace(/[^A-Za-z]/g, '').length >= sx.replace(/[\s,.\-]/g, '').length * 0.5); };
      // ghost + geo enforcement before AI (don't pay to classify junk)
      var lgood = litems.filter(function (p) {
        if (!p || p.status === 'NOT_FOUND') { lstats.skippedGhost++; return false; }
        var rich = ((p.experience || []).length) + ((p.skills || []).length) + String(p.summary || p.about || '').length;
        if (!rich) { lstats.skippedGhost++; return false; }
        var locAll = (String(p.location || '') + ' ' + (p.experience || []).map(function (e) { return e.location || ''; }).join(' ')).toLowerCase();
        if (wantC && locAll && locAll.indexOf(wantC.split(' ')[0]) < 0) { lstats.skippedCountry++; return false; }
        return true;
      });
      var lai = {};
      try {
        var LKEY = process.env.ANTHROPIC_API_KEY;
        if (LKEY && lgood.length) {
          var lcompact = lgood.map(function (x, k) { return { i: k, id: x.vanityName || String(k), title: (x.headline || ''), skills: (x.skills || []).slice(0, 25), desc: String(x.summary || x.about || '').slice(0, 1800) + ' ' + (x.experience || []).slice(0, 3).map(function (e) { return (e.title || '') + ' at ' + (e.companyName || ''); }).join('; ') }; });
          var lprompt = 'You are classifying LinkedIn profiles for a CYBERSECURITY consulting/staffing company. For EACH profile return JSON: id (copy exactly), security_relevance (0-100; 100 = hands-on cybersecurity professional), tools (security tools/tech mentioned), certifications (explicitly mentioned), standards (compliance frameworks mentioned), years (integer if stated else 0), role (short normalized role), contractor (true if the text signals freelance/consultant/contract availability). Only items explicitly present. Output ONLY a JSON array.\n\nPROFILES:\n' + JSON.stringify(lcompact);
          var lar = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': LKEY, 'anthropic-version': '2023-06-01' },
            body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 4000, messages: [{ role: 'user', content: lprompt }] }) });
          if (lar.ok) { var laj = await lar.json(); var ltxt = (laj.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join(''); var lm = ltxt.match(/\[[\s\S]*\]/); (lm ? JSON.parse(lm[0]) : []).forEach(function (o) { if (o && o.id) lai[String(o.id)] = o; }); }
        }
      } catch (e) {}
      var luniq = function (arr) { var sx = {}, o = []; arr.forEach(function (x) { var k = String(x || '').trim(); if (k && !sx[k.toLowerCase()]) { sx[k.toLowerCase()] = 1; o.push(k); } }); return o; };
      for (var li2 = 0; li2 < lgood.length; li2++) {
        var p = lgood[li2];
        var slug = p.vanityName || String(p.linkedinUrl || p.url || '').split('/in/')[1] || '';
        slug = String(slug).replace(/[\/?#].*$/, '');
        if (!slug) { lstats.skippedGhost++; continue; }
        var sid = 'linkedin-' + slug.toLowerCase();
        if (lrej[sid]) { lstats.skippedRejected++; continue; }
        var lex = await lcol.findOne({ sourceId: sid }, { projection: { _id: 1, managed: 1 } });
        if (lex && lex.managed) { lstats.skippedManaged++; continue; }
        var ai = lai[String(p.vanityName || li2)] || null; if (ai) lstats.aiEnriched++;
        var real = (p.experience || []).filter(function (e) { return e.duration; });
        var name = ((p.firstName || '') + ' ' + (p.lastName || '')).trim();
        if (!name || /\d/.test(name)) name = (p.headline || '').split('|')[0].trim().slice(0, 40) || slug;
        var hl = String(p.headline || ''); var hlOk = isLat(hl);
        var loc = isLat(p.location) ? p.location : ((real.filter(function (e) { return isLat(e.location); })[0] || {}).location || '');
        var months = 0; real.forEach(function (e) { var m1 = String(e.duration).match(/(\d+)\s*yr/), m2 = String(e.duration).match(/(\d+)\s*mo/); months += (m1 ? parseInt(m1[1]) * 12 : 0) + (m2 ? parseInt(m2[1]) : 0); });
        var yrs = months ? Math.round(months / 1.2) / 10 : 0;
        var stx = (String(p.summary || p.about || '') + ' ' + hl).match(/(\d{1,2})\s*\+?\s*(?:years|yrs)/i); if (stx && parseInt(stx[1]) > yrs) yrs = parseInt(stx[1]);
        if (ai && parseInt(ai.years) > yrs) yrs = parseInt(ai.years);
        var et0 = ((real[0] || {}).employmentType || '').toLowerCase();
        var ldoc = {
          sourceId: sid, source: 'linkedin', managed: false,
          name: name, currentRole: (ai && ai.role) || (real[0] && real[0].title) || (hlOk ? hl.split('|')[0].trim() : ''),
          currentCompany: (real[0] && real[0].companyName) || '',
          location: String(loc).replace(/,\s*India$/i, ''), country: wantC.replace(/\b\w/g, function (c) { return c.toUpperCase(); }),
          rateExpectation: '', linkedinUrl: (function(u){u=String(u||'').trim();return u?(/^https?:\/\//i.test(u)?u:'https://'+u):'https://www.linkedin.com/in/'+slug})(p.linkedinUrl || p.url), email: '',
          skills: luniq((p.skills || []).filter(function (sx) { return !/\b(school|university|college|institute)\b/i.test(sx); }).concat((ai && ai.tools) || [])).slice(0, 40),
          certifications: luniq(((p.certifications || []).map(function (cc) { return cc.name || cc; })).concat((ai && ai.certifications) || [])),
          compliance: luniq((ai && ai.standards) || []),
          yearsExperience: yrs, summary: String(p.summary || p.about || '').slice(0, 6000),
          securityFit: ai ? (parseInt(ai.security_relevance) || 0) : null, aiRole: (ai && ai.role) || '',
          engagementType: /freelance|self-employed|contract/.test(et0) ? 'Contractor' : ((ai && ai.contractor) ? 'Contractor' : 'Unknown'),
          contractorSignal: { likely: !!((ai && ai.contractor) || /freelance|self-employed|contract/.test(et0)) },
          fetchedAt: new Date()
        };
        var lNeedsT = false; try { var tf2 = require('./translate-fields'); lNeedsT = tf2.hasNonLatin(ldoc.location) || tf2.hasNonLatin(ldoc.currentRole) || tf2.hasNonLatin(hl); ldoc.headline = hl; } catch (e) {}
        if (lex) { await lcol.updateOne({ _id: lex._id }, { $set: ldoc }); lstats.updated++; if (lNeedsT) (lstats._tIds = lstats._tIds || []).push(lex._id); }
        else { ldoc.createdAt = new Date(); var lins = await lcol.insertOne(ldoc); lstats.inserted++; if (lNeedsT) (lstats._tIds = lstats._tIds || []).push(lins.insertedId); }
      }
      // #603: translate non-English headline/location to English right after harvest (one Haiku call per 40)
      if (lstats._tIds && lstats._tIds.length) { try { lstats.translated = await require('./translate-fields').translateAfterHarvest(lcol, lstats._tIds); } catch (e) {} delete lstats._tIds; }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: 'SUCCEEDED', done: true, stats: lstats }) };
    }
    // ============ #497 UPWORK TALENT HARVEST (bovi~upwork-talent-scraper) ============
    // startTalentScrape: {roles:[...], country:'india', count:10} -> one run, one search URL per role,
    // each continued from its persisted page cursor so repeat fetches surface NEW profiles.
    if (action === 'startTalentScrape') {
      var roles = (body.roles || []).map(function (r) { return String(r).trim(); }).filter(Boolean);
      var tCountry = String(body.country || 'india').trim().toLowerCase();
      var tCount = Math.min(Math.max(parseInt(body.count) || 10, 1), 50);
      if (!roles.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No roles selected' }) };
      var { getDb: gdb1 } = require('./db');
      var tdb = await gdb1();
      var curCol = tdb.collection('sourcing_cursors');
      var queries = [], urls = [];
      for (var qi = 0; qi < roles.length; qi++) {
        var key = roles[qi].toLowerCase() + '|' + tCountry;
        var cur = await curCol.findOne({ key: key });
        var page = (cur && cur.lastPage ? cur.lastPage : 0) + 1;
        // #607: 'any' = global search (no loc filter) — country is enforced later by the matcher, not at harvest
        var u = 'https://www.upwork.com/nx/search/talent/?' + (tCountry === 'any' ? '' : 'loc=' + encodeURIComponent(tCountry) + '&') + 'q=' + encodeURIComponent(roles[qi]) + (page > 1 ? '&page=' + page : '');
        queries.push({ role: roles[qi], key: key, page: page }); urls.push(u);
      }
      // #524b: ONE RUN PER ROLE — the actor's maxProfiles is a global sequential budget,
      // so a shared run starves every URL after the first. Per-role runs guarantee each
      // keyword is sampled, and cursors advance per role only when that role yields items.
      var per = Math.max(3, Math.ceil(tCount / queries.length));
      var runs = [];
      try {
        for (var ri = 0; ri < queries.length; ri++) {
          var tresp = await fetch('https://api.apify.com/v2/acts/bovi~upwork-talent-scraper/runs?token=' + APIFY_TOKEN, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ maxProfiles: per, searchUrls: [urls[ri]] })
          });
          if (!tresp.ok) { var tt = await tresp.text(); return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Failed to start talent scraper (' + queries[ri].role + ')', apifyResponse: tt.slice(0, 200), runs: runs }) }; }
          var trun = await tresp.json();
          await tdb.collection('sourcing_runs').insertOne({ runId: trun.data.id, datasetId: trun.data.defaultDatasetId, queries: [queries[ri]], country: tCountry, count: per, startedAt: new Date(), by: (typeof authResult !== 'undefined' && authResult && authResult.email) || '' });
          runs.push({ runId: trun.data.id, datasetId: trun.data.defaultDatasetId, role: queries[ri].role });
        }
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ started: true, runs: runs }) };
      } catch (e) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Talent scraper error: ' + e.message, runs: runs }) }; }
    }
    // checkTalentScrape: poll; on SUCCEEDED insert into consultant_profiles (managed:false, source:'upwork')
    // with upsert-by-upworkId, managed-skip, rejects filter; then advance page cursors.
    if (action === 'checkTalentScrape') {
      var { getDb: gdb2 } = require('./db');
      var cdb = await gdb2();
      var rr = await fetch('https://api.apify.com/v2/actor-runs/' + body.runId + '?token=' + APIFY_TOKEN);
      var rj = await rr.json(); var rstatus = rj.data && rj.data.status;
      if (rstatus !== 'SUCCEEDED' && rstatus !== 'FAILED' && rstatus !== 'ABORTED' && rstatus !== 'TIMED-OUT')
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: rstatus, done: false }) };
      if (rstatus !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: rstatus, done: true, error: 'Scraper ' + rstatus }) };
      var dsId = body.datasetId || (rj.data && rj.data.defaultDatasetId);
      var ir = await fetch('https://api.apify.com/v2/datasets/' + dsId + '/items?token=' + APIFY_TOKEN + '&format=json');
      var items = await ir.json(); if (!Array.isArray(items)) items = [];
      var ccol = cdb.collection('consultant_profiles');
      var rejSet = {}; (await cdb.collection('sourcing_rejects').find({ source: 'upwork' }).project({ sourceId: 1 }).toArray()).forEach(function (r) { rejSet[r.sourceId] = 1; });
      var stats = { fetched: items.length, inserted: 0, updated: 0, skippedRejected: 0, skippedManaged: 0, skippedInvalid: 0, aiEnriched: 0 };
      // #508/#511: one LLM call for the batch — extract tools/tech/certs/standards and score security relevance
      var aiMap = {};
      try {
        var AKEY = process.env.ANTHROPIC_API_KEY;
        var valid = items.filter(function (x) { return x && x.freelancer_id; });
        if (AKEY && valid.length) {
          var compact = valid.map(function (x, k) { return { i: k, id: String(x.freelancer_id), title: x.title || '', skills: (x.skills || []).slice(0, 25), desc: String(x.description || '').slice(0, 2200) }; });
          var prompt = 'You are classifying freelancer profiles for a CYBERSECURITY services company. For EACH profile return a JSON object with: id (string, copy exactly), security_relevance (0-100: 100 = clearly a hands-on cybersecurity professional such as SOC analyst, SIEM/Sentinel engineer, pentester, cloud security engineer, IR, GRC; 0 = unrelated e.g. WordPress developer, generic IT support, marketing), tools (array: security tools/technologies/platforms explicitly mentioned, e.g. Splunk, Microsoft Sentinel, Burp Suite, Nessus, CrowdStrike, AWS, Azure, Wazuh), certifications (array: certification names explicitly mentioned, e.g. OSCP, OSEP, OSWP, CREST CPSA, CISSP, CEH, AZ-500, SC-200), standards (array: compliance frameworks/standards explicitly mentioned, e.g. ISO 27001, SOC 2, PCI DSS, HIPAA, GDPR, NIST CSF, MITRE ATT&CK), years (integer years of experience if stated, else 0), role (short normalized role, e.g. "Penetration Tester", "SOC Analyst"). Only include items explicitly present in the text. Output ONLY a JSON array, no prose.\n\nPROFILES:\n' + JSON.stringify(compact);
          var ar = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': AKEY, 'anthropic-version': '2023-06-01' },
            body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 4000, messages: [{ role: 'user', content: prompt }] }) });
          if (ar.ok) {
            var aj = await ar.json(); var txt = (aj.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('');
            var m = txt.match(/\[[\s\S]*\]/); var arr = m ? JSON.parse(m[0]) : [];
            arr.forEach(function (o) { if (o && o.id) aiMap[String(o.id)] = o; });
          }
        }
      } catch (e) { /* AI enrichment is best-effort */ }
      var certRe = /\b(OSCP|OSEP|OSWP|OSCE|CEH|CISSP|CISM|CISA|CCSP|CCSK|CRTP|CPENT|LPT|CRT|CPSA|Security\+|CySA\+|GCIH|GCIA|GPEN|GSEC|SC-100|SC-200|SC-300|AZ-500|AWS Certified Security(?: [-\u2013] Specialty)?|Certified Ethical Hacker|CompTIA [A-Za-z+]+)\b/g;
      var compRe = /\b(ISO\s?27001|ISO\s?27701|SOC\s?2|PCI[ -]?DSS|HIPAA|GDPR|NIST(?:\s?CSF|\s?800-53|\s?AI RMF)?|CIS Benchmarks?|MITRE ATT&CK|FedRAMP|CMMC|Zero Trust)\b/gi;
      for (var ii = 0; ii < items.length; ii++) {
        var it = items[ii]; if (!it || !it.freelancer_id) { stats.skippedInvalid++; continue; }
        var sid = 'upwork-' + it.freelancer_id;
        if (rejSet[sid]) { stats.skippedRejected++; continue; }
        var existing = await ccol.findOne({ sourceId: sid }, { projection: { _id: 1, managed: 1 } });
        if (existing && existing.managed) { stats.skippedManaged++; continue; }
        var desc = String(it.description || '');
        var uniq = function (arr) { var s = {}, o = []; arr.forEach(function (x) { var k = String(x).trim(); if (k && !s[k.toLowerCase()]) { s[k.toLowerCase()] = 1; o.push(k); } }); return o; };
        var ai = aiMap[String(it.freelancer_id)] || null; if (ai) stats.aiEnriched++;
        var certs = uniq((desc.match(certRe) || []).concat((it.title || '').match(certRe) || []).concat((ai && ai.certifications) || []));
        var comps = uniq((desc.match(compRe) || []).concat((it.skills || []).filter(function (s) { return compRe.test(s); })).concat((ai && ai.standards) || []));
        var doc = {
          sourceId: sid, source: 'upwork', managed: false,
          name: it.short_name || ((it.first_name || '') + ' ' + (it.last_name || '')).trim(),
          currentRole: String(it.title || '').split('|')[0].trim(), currentCompany: '',
          location: [it.city, it.state].filter(Boolean).join(', '), country: it.country || '',
          rateExpectation: it.hourly_rate_usd ? ('$' + it.hourly_rate_usd + '/hr') : '',
          skills: uniq((it.skills || []).filter(function (s) { return !compRe.test(s); }).concat((ai && ai.tools) || [])), certifications: certs, compliance: comps,
          securityFit: ai ? (parseInt(ai.security_relevance) || 0) : null, aiRole: (ai && ai.role) || '',
          summary: desc.slice(0, 6000), linkedinUrl: '', email: '', engagementType: 'Contractor',
          yearsExperience: (function(){ var m = (desc + ' ' + (it.title || '')).match(/(\d{1,2})\s*\+?\s*(?:years|yrs)/i); var r = m ? parseInt(m[1]) : 0; if (ai && parseInt(ai.years) > r) r = parseInt(ai.years); return r; })(),
          contractorSignal: { likely: true, employmentTypes: ['Freelance'] },
          upwork: { profileUrl: it.profile_url || '', earnings: it.total_earnings_usd, earningsHidden: !!it.earnings_hidden, hours: it.total_hours,
                    jss: it.job_success_flag, topRated: it.top_rated_status || '', jobs: { hourly: it.total_hourly_jobs, fixed: it.total_fixed_jobs, completed: it.total_completed_jobs },
                    rank: it.search_rank, query: it.search_query || '' },
          fetchedAt: new Date()
        };
        if (existing) { await ccol.updateOne({ _id: existing._id }, { $set: doc }); stats.updated++; }
        else { doc.createdAt = new Date(); await ccol.insertOne(doc); stats.inserted++; }
      }
      // advance cursors for this run's queries (only if the run actually returned results)
      var runDoc = await cdb.collection('sourcing_runs').findOne({ runId: body.runId });
      // #607: a run that returns NOTHING on page > 1 means the role's results are exhausted — the cursor had
      // walked past the last page and every later fetch asked for an empty page. Reset it so the next fetch
      // starts again from page 1 (refreshing existing profiles and picking up new ones), and tell the UI.
      var exhausted = [];
      if (runDoc && !items.length) {
        for (var qz = 0; qz < (runDoc.queries || []).length; qz++) {
          var qx = runDoc.queries[qz];
          if (qx.page > 1) { await cdb.collection('sourcing_cursors').updateOne({ key: qx.key }, { $set: { lastPage: 0, exhaustedAt: new Date(), lastEmptyPage: qx.page } }, { upsert: true }); exhausted.push({ role: qx.role, page: qx.page }); }
        }
        stats.exhausted = exhausted;
      }
      if (runDoc && items.length) {
        for (var qq = 0; qq < (runDoc.queries || []).length; qq++) {
          var q = runDoc.queries[qq];
          await cdb.collection('sourcing_cursors').updateOne({ key: q.key }, { $set: { key: q.key, role: q.role, country: runDoc.country, lastPage: q.page, updatedAt: new Date() } }, { upsert: true });
        }
        await cdb.collection('sourcing_runs').updateOne({ runId: body.runId }, { $set: { finishedAt: new Date(), stats: stats } });
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: 'SUCCEEDED', done: true, stats: stats }) };
    }
    if (action === 'startProfileScrape') {
      var profileUrls = body.urls || [];
      if (!profileUrls.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No profile URLs provided' }) };
      try {
        var resp = await fetch('https://api.apify.com/v2/acts/' + PROFILE_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'get-profiles',
            // #496: two modes — search by person name (+location), or by URL (slug-derived name)
            ...(body.searchName ? {} : {}),
            // #496c: URL mode passes the RAW URL as the keyword — the actor resolves URL
            // targets via a direct path that avoids the flaky text-search handler (user-verified
            // in the Apify console). Name mode remains a text search.
            // #496e: hybrid mode — name + URL together returns basics AND rich sections
            keywords: (body.searchName && profileUrls.length)
                     ? [ body.searchName, (function(u){u=String(u).trim();return u.endsWith('/')?u:u+'/'})(profileUrls[0]) ]
                     : body.searchName ? [ body.searchName ]
                     : profileUrls.map(function(u){ u=String(u).trim(); return u.endsWith('/')?u:u+'/'; }),
            // #496: country geo filter for name search (LinkedIn geoUrn ids)
            ...(body.searchName && body.searchCountry && ({ 'india':'102713980','united states':'103644278','usa':'103644278','united kingdom':'101165590','uk':'101165590','canada':'101174742' })[String(body.searchCountry).trim().toLowerCase()]
               ? { location: [ ({ 'india':'102713980','united states':'103644278','usa':'103644278','united kingdom':'101165590','uk':'101165590','canada':'101174742' })[String(body.searchCountry).trim().toLowerCase()] ] } : {}),
            limit: (body.searchName && !profileUrls.length) ? 8 : 3,
            profileFields: ['about','experience','organizations','skills','languages','honors','projects']
          })
        });
        var run = await resp.json();
        if (!run.data || !run.data.id) {
          return { statusCode: 200, headers: hdrs, body: JSON.stringify({
            error: 'Failed to start profile scraper',
            apifyStatus: resp.status,
            apifyResponse: run && run.error ? (run.error.message || run.error.type || JSON.stringify(run.error)) : JSON.stringify(run).slice(0, 300),
            urlCount: profileUrls.length
          }) };
        }
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ runId: run.data.id, datasetId: run.data.defaultDatasetId }) };
      } catch (e) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Start error: ' + e.message }) };
      }
    }

    // ACTION: checkProfileScrape - poll status once, return results if done
    if (action === 'checkProfileScrape') {
      var runId = body.runId;
      var datasetId = body.datasetId;
      if (!runId) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No runId' }) };
      try {
        var statusResp = await fetch('https://api.apify.com/v2/actor-runs/' + runId + '?token=' + APIFY_TOKEN);
        var statusData = await statusResp.json();
        var status = statusData.data ? statusData.data.status : 'UNKNOWN';
        if (status === 'RUNNING' || status === 'READY') {
          return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: status, done: false }) };
        }
        if (status !== 'SUCCEEDED') {
          return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: status, done: true, error: 'Scraper ' + status }) };
        }
        // Succeeded — fetch results
        var resultsResp = await fetch('https://api.apify.com/v2/datasets/' + datasetId + '/items?token=' + APIFY_TOKEN + '&format=json');
        var profiles = await resultsResp.json();
        // #496b: the actor emits NOT_FOUND placeholder items on barren searches — drop them
        // so an all-stub result counts as empty and the frontend auto-retry engages.
        profiles = (profiles || []).filter(function (p) { return p && p.status !== 'NOT_FOUND'; });
        // #490: when the original url is provided, keep only the slug-matching profile
        if (body.url) {
          var wantSlug = (String(body.url).split('/in/')[1] || '').replace(/[\/?#].*$/,'').toLowerCase();
          if (wantSlug) {
            var hit = (profiles || []).filter(function(p){
              var vn = (p.vanityName || '').toLowerCase();
              var lu = (p.linkedinUrl || p.url || '').toLowerCase();
              return vn === wantSlug || lu.indexOf('/in/' + wantSlug) >= 0;
            });
            if (hit.length) profiles = hit;
          }
        }
        var results = (profiles || []).map(function(p) {
          var company = '';
          var title = p.headline || '';
          // Priority 1: experience array (when available)
          if (p.experience && p.experience.length > 0) {
            company = p.experience[0].companyName || '';
            if (p.experience[0].title) title = p.experience[0].title;
          }
          // Priority 2: extract from headline "Title at Company" or "Title | ... at Company"
          if (!company && p.headline) {
            company = extractCompanyFromHeadline(p.headline);
          }
          return {
            url: p.linkedinUrl || p.url || '',
            name: ((p.firstName || '') + ' ' + (p.lastName || '')).trim() || p.vanityName || '',
            company: company, title: title, status: p.status || '',
            // #490: pass the rich fields through instead of discarding them
            headline: p.headline || '', location: p.location || '',
            summary: p.summary || p.about || '',
            experience: p.experience || [], education: p.education || [],
            certifications: p.certifications || [], skills: p.skills || [],
            linkedinUrl: p.linkedinUrl || p.url || '', vanityName: p.vanityName || ''
          };
        });
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ status: status, done: true, profiles: results }) };
      } catch (e) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Check error: ' + e.message }) };
      }
    }

    // ACTION: scrapeProfiles - Scrape LinkedIn person profiles to get current company
    if (action === 'scrapeProfiles') {
      var profileUrls = body.urls || [];
      if (!profileUrls.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No profile URLs provided' }) };
      try {
        // Start Bebity LinkedIn Premium Actor (get-profiles)
        var resp = await fetch('https://api.apify.com/v2/acts/' + PROFILE_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'get-profiles',
            keywords: profileUrls,
            profileFields: ['about', 'experience', 'organizations']
          })
        });
        var run = await resp.json();
        if (!run.data || !run.data.id) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Failed to start profile scraper' }) };
        var runId = run.data.id;

        // Poll for completion (max 4 minutes)
        var maxPolls = 48;
        for (var p = 0; p < maxPolls; p++) {
          await new Promise(function(r) { setTimeout(r, 5000) });
          var statusResp = await fetch('https://api.apify.com/v2/actor-runs/' + runId + '?token=' + APIFY_TOKEN);
          var statusData = await statusResp.json();
          if (statusData.data && (statusData.data.status === 'SUCCEEDED' || statusData.data.status === 'FAILED' || statusData.data.status === 'ABORTED')) {
            if (statusData.data.status !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Profile scraper ' + statusData.data.status }) };
            break;
          }
        }

        // Fetch results
        var datasetId = run.data.defaultDatasetId;
        var resultsResp = await fetch('https://api.apify.com/v2/datasets/' + datasetId + '/items?token=' + APIFY_TOKEN + '&format=json');
        var profiles = await resultsResp.json();

        // Extract current company from experience array (first entry = most recent)
        var results = (profiles || []).map(function(p) {
          var company = '';
          var title = p.headline || '';
          if (p.experience && p.experience.length > 0) {
            // First experience entry is the current/most recent role
            company = p.experience[0].companyName || '';
            if (p.experience[0].title) title = p.experience[0].title;
          }
          return {
            url: p.linkedinUrl || p.url || '',
            name: ((p.firstName || '') + ' ' + (p.lastName || '')).trim() || p.vanityName || '',
            company: company,
            title: title,
            status: p.status || ''
          };
        });

        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ profiles: results, total: results.length }) };
      } catch (e) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Profile scraper error: ' + e.message }) };
      }
    }

    if (action === 'processAndSave') {
      var jobs = body.jobs || [];
      // Filter for cybersecurity relevance
      jobs = jobs.filter(function(j) { return isCyberRelevant(j.title, j.description); });
      if (!jobs.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: 0, filtered: true }) };

      var { getDb } = require('./db');
      var db = await getDb();
      var col = db.collection('jobs');

      // Extraction patterns (same as job-search.js)
      var TOOL_RE = /Microsoft\s*Defender(?:\s*(?:for\s*)?(?:Endpoint|Cloud|Identity|Office|Cloud\s*Apps))?|Microsoft\s*Sentinel|Microsoft\s*Entra(?:\s*ID)?|Microsoft\s*(?:Information\s*Protection|Purview|Intune)|M365(?:\s*Security)?|Azure\s*(?:Sentinel|AD|Monitor|Log\s*Analytics)|Conditional\s*Access|Azure|Splunk|QRadar|CrowdStrike|SentinelOne|Palo\s*Alto|Cortex\s*XDR|Cortex\s*XSOAR|LogRhythm|Elastic\s*(?:Security|SIEM)|Chronicle|Tenable|Qualys|Nessus|Rapid7|Carbon\s*Black|Fortinet|FortiSIEM|FortiGate|FortiAnalyzer|FortiManager|Check\s*Point|Cisco\s*(?:ASA|Firepower|SecureX|Umbrella)|Snort|Suricata|Wireshark|Burp\s*Suite|Metasploit|Phantom|Swimlane|KQL|SPL|YARA|Sigma|\bDNS\b|\bDHCP\b|\bNTP\b|\bBGP\b|\bOSPF\b|\bRIP\b|\bMPLS\b|\bVPN\b|IPSec|ServiceNow|Jira|Proofpoint|Mimecast|Zscaler|Okta|CyberArk|BeyondTrust|Varonis|DarkTrace|Vectra|Tanium|Exabeam|Securonix|AWS|GCP|Google\s*Cloud|Prisma\s*Cloud|Wiz|Terraform|Ansible|Kubernetes|Docker|Jenkins|JavaScript|TypeScript|(?<![\w.])Java(?!Script)|\.NET(?:\s*Core)?|(?<!\w)C#|(?<!\w)C\+\+|Python|Bash|PowerShell|Golang|Go\s*Lang|Ruby|Perl|Rust|Scala|Kotlin|Shell\s*script(?:ing)?|SIEM|SOAR|EDR|XDR|NDR|IDS[\s\/]*IPS|DLP|WAF|CASB|CSPM|IAM|PAM|MFA|SSO|UEBA|Aqua|Twistlock|Trivy|Falco|Sysdig|Anchore|Checkov|McAfee(?:\s*(?:SIEM|ESM|ePO))?|Trellix|SD[\s-]*WAN|SCADA|Modbus|DNP3|OPC[\s-]*UA?|Federated\s*Identity|AWS\s*VPC\s*Flow\s*Logs|TCP\/IP|DNS|VPN|IPSec|LLM\s*(?:agents?|vulnerabilit(?:y|ies)|security|applications?|guardrails?)|Large\s*Language\s*Models?|LLMs?|RAG\s*(?:systems?|pipelines?|applications?)|Retrieval[\s-]*Augmented\s*Generation|\bRAG\b|GenAI|Generative\s*AI|Agentic\s*AI|AI\s*agents?|AI\s*(?:security|red\s*team(?:ing)?|governance)|AI\/ML\s*security|ML\s*security|Prompt\s*injection|LangChain|LangGraph|LlamaIndex|Vector\s*(?:databases?|stores?)|MLOps|LLMOps|SAST|DAST|CI\/CD|DevSecOps/gi;
      var CERT_RE = /CISSP|CISM|CISA|CEH|OSCP|OSCE|GPEN|GCIH|GCIA|GCED|GCFA|GCFE|GNFA|GMON|GSEC|GREM|GWAPT|CompTIA\s*Security\+|CompTIA\s*CySA\+|CompTIA\s*CASP\+|CompTIA\s*Network\+|CompTIA\s*Server\+|CompTIA\s*A\+|CompTIA\s*Linux\+|CompTIA\s*Cloud\+|CompTIA\s*PenTest\+|CompTIA\s*SecurityX|(?<![\w+])Security\+|(?<![\w+])Network\+|(?<![\w+])CySA\+|(?<![\w+])PenTest\+|(?<![\w+])CASP\+|SC-100|SC-200|SC-300|SC-400|AZ-\d{3}|DP-\d{3}|AI-\d{3}|MS-\d{3}|PL-\d{3}|CCSP|CCNA|CCNP|CRISC|SSCP|SANS|GIAC|ITIL|PCNSE|SABSA|NSE\s*[4-8]|Fortinet\s*NSE|Azure\s*Security\s*Engineer(?:\s*Associate)?/gi;
      var COMP_RE = /SOC\s*2|ISO\s*27001|NIST\s*(?:SP\s*)?800-53|NIST\s*(?:SP\s*)?800-61|NIST\s*(?:SP\s*)?800-171|NIST\s*CSF|PCI[\s-]*DSS|HIPAA|GDPR|FedRAMP|HITRUST|CMMC|CCPA|FISMA|SOX|COBIT|CIS\s*Controls|MITRE\s*ATT&CK|Zero\s*Trust|NERC\s*CIP|OWASP(?:\s*Top\s*(?:10|Ten)\s*for\s*LLMs?(?:\s*Applications?)?|\s*LLM\s*Top\s*(?:10|Ten)|\s*Top\s*(?:10|Ten)|\s*LLM|\s*ASVS|\s*SAMM|\s*MASVS)?|MITRE\s*ATLAS|NIST\s*AI\s*(?:RMF|Risk\s*Management\s*Framework)|ISO[\s\/]*IEC\s*42001|ISO\s*42001|EU\s*AI\s*Act|NIST\s*RMF|STIX[\s\/]*TAXII|\bCIS\b|\bNIST\b/gi;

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
        var NORM = {'java':'Java','javascript':'JavaScript','typescript':'TypeScript','.net':'.NET','.net core':'.NET Core','c#':'C#','c++':'C++','rust':'Rust','scala':'Scala','kotlin':'Kotlin','shell script':'Shell Scripting','shell scripting':'Shell Scripting','ruby':'Ruby','perl':'Perl','python':'Python','bash':'Bash','powershell':'PowerShell','golang':'Golang','siem':'SIEM','soar':'SOAR','edr':'EDR','xdr':'XDR','ndr':'NDR','ids/ips':'IDS/IPS','dlp':'DLP','waf':'WAF','casb':'CASB','cspm':'CSPM','cwpp':'CWPP','cnapp':'CNAPP','iam':'IAM','pam':'PAM','mfa':'MFA','sso':'SSO','ueba':'UEBA','tcp/ip':'TCP/IP','dns':'DNS','vpn':'VPN','ipsec':'IPSec','sast':'SAST','dast':'DAST','ci/cd':'CI/CD','devsecops':'DevSecOps','spl':'SPL','kql':'KQL','yara':'YARA','aws':'AWS','gcp':'GCP','azure':'Azure','python':'Python','bash':'Bash','powershell':'PowerShell','golang':'Golang','splunk':'Splunk','crowdstrike':'CrowdStrike','sentinelone':'SentinelOne','microsoft sentinel':'Microsoft Sentinel','microsoft defender':'Microsoft Defender','zero trust':'Zero Trust','mitre att&ck':'MITRE ATT&CK','cyber kill chain':'Cyber Kill Chain','rbac':'RBAC','grc':'GRC','osint':'OSINT'};
        var m = tokenMatches(text, re), seen = {};
        return m.filter(function(v) { var k = v.toLowerCase().trim(); if (seen[k]) return false; seen[k] = true; return true; }).map(function(v) {
          var k = v.toLowerCase().trim(); return NORM[k] || v;
        }).slice(0, 12);
      }

      function detectJobType(contractType, desc) {
        if (/contract/i.test(contractType)) return 'Contract';
        if (/full.?time/i.test(contractType)) return 'Full-time';
        if (/part.?time/i.test(contractType)) return 'Part-time';
        if (/intern/i.test(contractType)) return 'Internship';
        if (/\bcontract\b/i.test(desc)) return 'Contract';
        return 'Full-time';
      }

      function detectRemote(desc, loc) {
        if (/\bremote\b/i.test(loc)) return 'Yes';
        if (/\b(?:fully\s*remote|100%\s*remote|remote\s*(?:position|role|work)|Location\s*:\s*Remote)\b/i.test(desc)) return 'Yes';
        if (/\bhybrid\b/i.test(desc) || /\bhybrid\b/i.test(loc)) return 'Hybrid';
        return 'No';
      }

      var ops = [];
      var processed = [];

      for (var i = 0; i < jobs.length; i++) {
        var j = jobs[i];
        var desc = j.description || '';
        var fullText = (j.title || '') + ' ' + desc;

        var tools = uniqueMatch(fullText, TOOL_RE).join(', ') || 'See details';
        // #548: required experience ("10+ years of experience...")
        var expm = fullText.match(/(\d{1,2})\s*\+?\s*(?:years?|yrs)[^.\n]{0,60}?experience/i) || fullText.match(/experience[^.\n]{0,60}?(\d{1,2})\s*\+?\s*(?:years?|yrs)/i);
        var experienceRequired = expm ? (expm[1] + '+ years') : '';
        var certs = uniqueMatch(fullText, CERT_RE).join(', ') || 'See details';
        var compliance = uniqueMatch(fullText, COMP_RE).join(', ') || 'See details';
        var jobType = detectJobType(j.contractType, desc);
        var remote = detectRemote(desc, j.location);

        // Build contact string from poster
        var contact = '';
        // #701: poster / rate written only in the description text ("Posted By: ...", "$45/hour")
        var pf701 = { posterName: '', posterEmail: '', rate: '' };
        try { pf701 = require('./engagement').extractPostingFacts(desc); } catch (e) {}
        if (!j.posterFullName && pf701.posterName) j.posterFullName = pf701.posterName;
        if (!j.salary && pf701.rate) j.salary = pf701.rate;
        if (j.posterFullName) {
          contact = j.posterFullName;
          if (j.posterProfileUrl) contact += ' (' + j.posterProfileUrl + ')';
        }

        // #273: Ensure LinkedIn URL goes to companyLinkedin, not companyUrl
        var saveCompanyUrl = j.companyUrl || '';
        var saveCompanyLinkedin = j.companyLinkedin || '';
        if (saveCompanyUrl.indexOf('linkedin.com/company') > -1) {
          saveCompanyLinkedin = saveCompanyLinkedin || saveCompanyUrl;
          saveCompanyUrl = '';
        }

        var jobDoc = {
          jobId: j.jobId,
          linkedinJobId: j.linkedinJobId,
          title: j.title,
          titleClean: j.title,
          company: j.company,
          companyUrl: saveCompanyUrl,
          companyLinkedin: saveCompanyLinkedin,
          companyLogo: j.companyLogo,
          location: j.location,
          description: desc,
          salary: j.salary || 'Not disclosed',
          datePosted: j.datePosted ? new Date(j.datePosted) : null,
          jobType: jobType,
          contractDuration: extractContractDuration(desc),   // #411
          remote: remote,
          tools: tools,
          certifications: certs,
          experience: experienceRequired || undefined,  // #548: engine reads job.experience
          compliance: compliance,
          contact: contact,
          posterFullName: j.posterFullName || '',
          posterProfileUrl: j.posterProfileUrl || '',
          posterEmail: pf701.posterEmail || '',
          contractToHire: (function () { try { return require('./engagement').isContractToHire((j.title || '') + ' ' + desc); } catch (e) { return false; } })(),   // #702
          source: 'LinkedIn',
          sourceApi: 'apify-bebity',
          applyLink: j.applyLink,
          jobUrl: j.jobUrl,
          experienceLevel: j.experienceLevel || '',
          sector: j.sector || '',
          benefits: j.benefits || '',
          applicationsCount: j.applicationsCount || '',
          eligibility: 'Open',
          detectedCountry: detectCountryFromLocation(j.location),
          dateScanned: new Date()
        };
        // #616: LinkedIn location is often just the country; take the city from a "Location(s): …" line in the JD
        try { var em616 = require('./engagement'); if (em616.isBareLocation(jobDoc.location)) { var jl616 = em616.extractJdLocation(jobDoc.description); if (jl616) { jobDoc.locationOrig = jobDoc.location || ''; jobDoc.location = jl616 + (jobDoc.detectedCountry && jl616.toLowerCase().indexOf(jobDoc.detectedCountry.toLowerCase()) < 0 ? ', ' + jobDoc.detectedCountry : ''); } } } catch (e) {}

        // #559: dedup by linkedinJobId / jobId / content fingerprint (title+company+location)
        var fpBasis = (String(jobDoc.titleClean || jobDoc.title || '').toLowerCase().trim() + '|' + String(jobDoc.company || '').toLowerCase().trim() + '|' + String(jobDoc.location || '').toLowerCase().trim());
        var fpH = 0; for (var fz = 0; fz < fpBasis.length; fz++) { fpH = ((fpH << 5) - fpH + fpBasis.charCodeAt(fz)) | 0; }
        var fpKey = 'fp_' + Math.abs(fpH).toString(36);
        var orArr = [];
        if (j.linkedinJobId) orArr.push({ linkedinJobId: j.linkedinJobId });
        if (j.jobId) orArr.push({ jobId: j.jobId });
        orArr.push({ fpKey: fpKey });
        ops.push({
          updateOne: {
            filter: { $or: orArr },
            update: {
              $set: {
                title: jobDoc.title, titleClean: jobDoc.titleClean, company: jobDoc.company,
                companyUrl: jobDoc.companyUrl, companyLogo: jobDoc.companyLogo,
                location: jobDoc.location, description: jobDoc.description,
                salary: jobDoc.salary, datePosted: jobDoc.datePosted,
                contractDuration: jobDoc.contractDuration,
                tools: jobDoc.tools, certifications: jobDoc.certifications,
                compliance: jobDoc.compliance, contact: jobDoc.contact,
                posterFullName: jobDoc.posterFullName, posterProfileUrl: jobDoc.posterProfileUrl,
                source: jobDoc.source, sourceApi: jobDoc.sourceApi,
                applyLink: jobDoc.applyLink, jobUrl: jobDoc.jobUrl,
                experienceLevel: jobDoc.experienceLevel, sector: jobDoc.sector,
                benefits: jobDoc.benefits, applicationsCount: jobDoc.applicationsCount,
                detectedCountry: jobDoc.detectedCountry, dateScanned: jobDoc.dateScanned, fpKey: fpKey,
                engagementModel: (function(){var e=require('./engagement').classifyEngagement(jobDoc);jobDoc._eng=e;return e.model})(), offshoreOk: jobDoc._eng.offshoreOk, engagementEvidence: jobDoc._eng.evidence   // #592
              },
              $setOnInsert: Object.assign({
                status: 'new', companyType: '', notes: '',
                jobType: jobDoc.jobType, remote: jobDoc.remote,
                eligibility: jobDoc.eligibility, linkedinJobId: jobDoc.linkedinJobId,
                jobId: jobDoc.jobId
              }, body.autoRunId ? { autoRunId: String(body.autoRunId), searchedBy: body.userEmail || 'automation@secvisiontech.com' } : {})   // #681: rows inserted by a scheduled run carry the run id
            },
            upsert: true
          }
        });

        processed.push(jobDoc);
      }

      var savedCount = 0, insertedCount = 0;
      if (ops.length > 0) {
        var result = await col.bulkWrite(ops, { ordered: false });
        savedCount = (result.upsertedCount || 0) + (result.modifiedCount || 0); insertedCount = result.upsertedCount || 0;
      }

      // Save poster as contact if available
      var contactsCol = db.collection('contacts');
      for (var k = 0; k < jobs.length; k++) {
        if (jobs[k].posterFullName && jobs[k].posterProfileUrl) {
          try {
            await contactsCol.updateOne(
              { company: jobs[k].company, linkedin: jobs[k].posterProfileUrl },
              { $set: {
                company: jobs[k].company, name: jobs[k].posterFullName.replace(/[^\w\s]/g, ''),
                designation: 'Job Poster (LinkedIn)', email: 'N/A',
                linkedin: jobs[k].posterProfileUrl, source: 'LinkedIn Job Post',
                updatedAt: new Date()
              }, $setOnInsert: { createdAt: new Date() } },
              { upsert: true }
            );
          } catch(e) { /* ignore dups */ }
        }
      }

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        saved: savedCount, inserted: insertedCount, total: processed.length, newJobs: ops.length
      })};
    }

    // ACTION: cleanupNonCyber - remove non-cybersecurity jobs from DB
    if (action === 'cleanupNonCyber') {
      var { getDb } = require('./db');
      var db = await getDb();
      var col = db.collection('jobs');
      // Check ALL jobs from LinkedIn sources (apify-bebity, linkedin.com, etc.)
      var linkedinJobs = await col.find({
        $or: [
          { sourceApi: 'apify-bebity' },
          { source: { $regex: 'linkedin', $options: 'i' } },
          { applyLink: { $regex: 'linkedin\\.com', $options: 'i' } },
          { jobUrl: { $regex: 'linkedin\\.com', $options: 'i' } }
        ]
      }).project({ _id: 1, title: 1, description: 1 }).toArray();
      var toDelete = [];
      linkedinJobs.forEach(function(j) {
        if (!isCyberRelevant(j.title, j.description)) toDelete.push(j._id);
      });
      var deleted = 0;
      if (toDelete.length > 0) {
        var result = await col.deleteMany({ _id: { $in: toDelete } });
        deleted = result.deletedCount || 0;
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ checked: linkedinJobs.length, deleted: deleted, kept: linkedinJobs.length - deleted }) };
    }

    return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Unknown action' }) };
  } catch(e) {
    console.error('Apify error:', e);
    return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: e.message }) };
  }
};

// Cybersecurity relevance filter — reject non-IT jobs
function isCyberRelevant(title, desc) {
  var t = (title || '').toLowerCase();
  var d = (desc || '').toLowerCase();

  // Strip "with Security Clearance" — it's not a cyber keyword
  t = t.replace(/\bwith\s+security\s+clearance\b/gi, '').replace(/\bsecurity\s+clearance\b/gi, '').trim();

  // Reject known non-IT titles immediately
  var NON_IT = /\b(humint|sigint|geoint|masint|imint|osint\s*analyst|maintenance|customer\s*success|optimizer|program\s*analyst|budget\s*analyst|financial\s*analyst|hr\s*analyst|compensation\s*analyst|operations?\s*(?:concept\s*)?analyst|concept\s*analyst|business\s*analyst|supply\s*chain|logistics|nurse|clinical|pharmacist|medical|social\s*worker|case\s*manager|paralegal|loan\s*officer|mortgage|real\s*estate|truck\s*driver|warehouse|forklift|cashier|retail|food\s*service|janitor|custodian|landscap|plumber|intelligence\s*analyst(?!\s*(?:cyber|threat\s*intel))|policy\s*analyst|research\s*analyst(?!\s*(?:cyber|security|threat))|space\s*(?:threat|analyst|operations)|operational\s*concept|weapons?\s*analyst|mission\s*analyst|battle|combat|acquisition\s*analyst|contracts?\s*(?:specialist|analyst|manager)|procurement|j-?\s*\d+\b)\b/i;
  if (NON_IT.test(t)) return false;

  // Defense/military context — even if cyber keywords present, verify with description
  var DEFENSE_CONTEXT = /\b(clearance|dod|military|defense|army|navy|air\s*force|marines|pentagon|joint\s*staff|combatant|classified|top\s*secret|ts[\s\/]*sci|space\s*command|norad|stratcom|centcom|socom)\b/i;
  var hasDefenseContext = DEFENSE_CONTEXT.test(title || '');

  // Title contains specific cybersecurity keywords
  var CYBER_TITLE = /\b(soc\s*analyst|soc\s*engineer|soc\s*manager|soc\s*lead|security\s*(?:analyst|engineer|architect|consultant|operations|specialist|administrator|manager|director|researcher)|cyber(?:security)?|infosec|siem|threat\s*(?:analyst|hunter|intelligence|researcher)|incident\s*(?:response|handler|analyst)|malware\s*analyst|forensic|pentest|penetration\s*test|vulnerability\s*(?:analyst|engineer|manager)|devsecops|secops|ciso|csirt|dfir|blue\s*team|red\s*team|purple\s*team|cloud\s*security|network\s*security|information\s*security|it\s*security|application\s*security|security\s*monitoring|detection\s*(?:engineer|analyst)|endpoint\s*security)\b/i;

  if (CYBER_TITLE.test(t)) {
    // If defense context, also require 2+ cyber signals in description
    if (hasDefenseContext) {
      var cyberCount = 0;
      [/\bsiem\b/i, /\bedr\b/i, /\bsecurity\s*operations\s*center\b/i, /\bfirewall/i,
       /\bsplunk|crowdstrike|sentinel/i, /\bmalware\b/i, /\bphishing\b/i,
       /\bcybersecurity\b/i, /\bincident\s*response/i, /\bids[\s\/]*ips\b/i
      ].forEach(function(re) { if (re.test(d)) cyberCount++; });
      return cyberCount >= 2;
    }
    return true;
  }

  // Title is generic — check description for 3+ cyber signals
  var cyberSignals = 0;
  var SIGNALS = [/\bsiem\b/i, /\bedr\b/i, /\bsoc\b/i, /\bsecurity\s*operations/i, /\bincident\s*response/i,
    /\bthreat\s*(?:hunt|detect|intel)/i, /\bfirewall/i, /\bids[\s\/]*ips\b/i, /\bmitre\s*att/i,
    /\bcrowdstrike|sentinel(?:one)?|splunk|qradar\b/i, /\bmalware\b/i, /\bphishing\b/i,
    /\bcybersecurity\b/i, /\bvulnerability/i, /\bpenetration\s*test/i, /\bnist\b/i,
    /\bcompti?a\s*security/i, /\bcissp\b/i, /\boscp\b/i, /\bgcih\b/i];
  SIGNALS.forEach(function(re) { if (re.test(d)) cyberSignals++; });

  return cyberSignals >= 3;
}

// #411: Extract contract length from the description. This existed only in the JSearch
// path (job-search.js), so LinkedIn-scanned jobs never got a duration — even when the
// description clearly said "Contract Length: 18 Months".
function extractContractDuration(desc) {
  var d = String(desc || '');
  var patterns = [
    // Ranges first, so "6-12 months" doesn't match as just "6 months"
    /\b(?:duration|length|term|period)\s*(?:[\-–—:]\s*)?(\d+)\s*(?:[\-–—]|to)\s*(\d+)\s*(?:months?|mos?)/i,
    /\b(\d+)\s*(?:[\-–—]|to)\s*(\d+)\s*(?:months?|mos?)\s*(?:contract|engagement|initial|assignment)/i,
    // Single values — covers "Contract Length: 18 Months", "Duration - 12 months"
    /\b(?:contract\s*)?(?:duration|length|term|period)\s*(?:[\-–:]\s*)?(\d+)[\s-]*(?:months?|mos?)/i,
    /\b(\d+)[\s-]*(?:months?|mos?)\s*(?:contract|engagement|assignment|initial|rolling|duration)/i,
    /\b(?:initial\s*)?(?:contract|engagement)\s*(?:[\-–:]\s*)?(\d+)[\s-]*(?:months?|mos?)/i,
    /\b(?:contract|engagement)(?:\s+\w+){0,2}\s*\(\s*(\d+)[\s-]*(?:months?|mos?)[^)]*\)/i,
    /\b(?:contract[\s-]*to[\s-]*hire|c2h|temp[\s-]*to[\s-]*perm)\s*(?:after\s*)?(\d+)[\s-]*(?:months?|mos?)/i,
    /\b(\d+)[\s-]*(?:months?|mos?)\s*(?:\+\s*(?:\d+\s*)?(?:months?|extension))/i,
    /\b(?:duration|length|term|period)\s*(?:[\-–:]\s*)?(\d+)[\s-]*(?:weeks?)/i,
    // Year-based
    /\b(\d+)[\s-]*(?:year|yr)s?\s*(?:renewable|rolling|extendable|fixed[\s-]*term)?\s*(?:contract|engagement|assignment)/i,
    /\b(?:contract|engagement)\s*(?:[\-–:(]\s*)?(\d+)[\s-]*(?:year|yr)/i
  ];
  for (var i = 0; i < patterns.length; i++) {
    var m = d.match(patterns[i]);
    if (!m) continue;
    if (m[2] && i <= 1) {
      var r1 = parseInt(m[1]), r2 = parseInt(m[2]);
      if (r1 >= 1 && r1 <= 36 && r2 >= 1 && r2 <= 36 && r2 > r1) return r1 + '-' + r2 + ' months';
      continue;
    }
    var num = parseInt(m[1]);
    if (i >= 9) {                                   // year patterns
      if (num >= 1 && num <= 5) return num === 1 ? '1 year' : num + ' years';
      continue;
    }
    if (i === 8) {                                  // weeks pattern
      if (num >= 1 && num <= 104) return num + ' weeks';
      continue;
    }
    if (num >= 1 && num <= 36) return num + ' months';
  }
  return '';
}

function detectCountryFromLocation(loc) {
  if (!loc) return 'Unknown';
  var l = loc.toLowerCase();

  // #670b: an explicit country name in the location wins over every partial-word heuristic below —
  // "Sydney, New South Wales, Australia" was landing on United Kingdom via the bare "wales" test.
  var EXPLICIT = [['australia', 'Australia'], ['new zealand', 'New Zealand'], ['united states', 'United States'], ['canada', 'Canada'],
    ['united kingdom', 'United Kingdom'], ['germany', 'Germany'], ['france', 'France'], ['india', 'India'], ['switzerland', 'Switzerland'],
    ['netherlands', 'Netherlands'], ['singapore', 'Singapore'], ['ireland', 'Ireland'], ['united arab emirates', 'United Arab Emirates'],
    ['saudi arabia', 'Saudi Arabia'], ['south africa', 'South Africa'], ['sweden', 'Sweden'], ['denmark', 'Denmark'], ['norway', 'Norway'],
    ['finland', 'Finland'], ['belgium', 'Belgium'], ['austria', 'Austria'], ['spain', 'Spain'], ['italy', 'Italy'], ['poland', 'Poland'],
    ['portugal', 'Portugal'], ['japan', 'Japan'], ['malaysia', 'Malaysia'], ['philippines', 'Philippines'], ['hong kong', 'Hong Kong'],
    ['qatar', 'Qatar'], ['israel', 'Israel'], ['mexico', 'Mexico'], ['brazil', 'Brazil']];
  for (var ei = 0; ei < EXPLICIT.length; ei++) {
    if (new RegExp('\\b' + EXPLICIT[ei][0] + '\\b', 'i').test(l)) return EXPLICIT[ei][1];
  }
  if (/\b(new south wales|queensland|victoria|tasmania|western australia|south australia|northern territory|australian capital territory|nsw|qld|vic|tas|act)\b/i.test(l)
      && !/\b(canada|british columbia|bc)\b/i.test(l)) return 'Australia';   // Victoria, BC stays Canada (handled below too)

  // Canadian provinces/territories are decisive — check BEFORE the US state codes,
  // because "CA" is ambiguous (California vs the ISO code for Canada) and several
  // Canadian job boards write locations as "Halifax, Nova Scotia, CA" or just "CA".
  var CA_PROVINCE = /\b(Alberta|British Columbia|Manitoba|New Brunswick|Newfoundland|Labrador|Nova Scotia|Ontario|Prince Edward|Quebec|Saskatchewan|Yukon|Nunavut|Northwest Territories)\b/i;
  if (CA_PROVINCE.test(loc) || /\bcanada\b/i.test(l)) return 'Canada';

  // Bare "CA" with no other geography = the ISO country code for Canada
  // (that's how Canadian boards populate it), NOT California.
  if (/^\s*CA\s*$/i.test(loc)) return 'Canada';

  // "<City>, CA" with no Canadian signal => California, i.e. United States.
  // Known Canadian cities are excluded so "Toronto, CA" stays Canada.
  var CA_CITY = /\b(toronto|montreal|montréal|vancouver|calgary|edmonton|ottawa|winnipeg|hamilton|kitchener|victoria|halifax|oshawa|windsor|saskatoon|regina|barrie|kelowna|abbotsford|sudbury|kingston|guelph|moncton|brantford|thunder bay|sherbrooke|peterborough|lethbridge|nanaimo|kamloops|fredericton|mississauga|brampton|surrey|laval|markham|vaughan|gatineau|longueuil|burnaby|richmond hill|oakville|burlington|waterloo|milton|cambridge|whitby|coquitlam|langley)\s*,\s*CA\b/i;
  if (CA_CITY.test(loc)) return 'Canada';

  var US_STATES = /\b(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b/;
  var US_STATE_NAMES = /\b(California|Texas|New York|Florida|Illinois|Virginia|Washington|Georgia|Massachusetts|Colorado|Arizona|Ohio|Michigan|Pennsylvania|Maryland|Minnesota|Oregon|Nevada|Utah|Missouri|Indiana|Wisconsin|Tennessee|Alabama|Connecticut|New Jersey|North Carolina|South Carolina|Kentucky|Louisiana|Oklahoma|Iowa|Kansas|Arkansas|Mississippi|Nebraska|Idaho|Hawaii|Maine|New Hampshire|Rhode Island|Montana|Delaware|South Dakota|North Dakota|Vermont|Wyoming|West Virginia|New Mexico)\b/i;
  if (US_STATES.test(loc) || US_STATE_NAMES.test(loc) || /united states|usa/i.test(loc)) return 'United States';

  // #688: LinkedIn often gives only "Greater Perth Area" / "Greater Edinburgh Area" — resolve well-known cities
  if (/\b(perth|sydney|melbourne|brisbane|adelaide|canberra|hobart|darwin|gold coast|newcastle,? nsw|wollongong|geelong)\b/i.test(l) && !/\b(scotland|uk|united kingdom|florida|\bfl\b|australia)\b/i.test(l)) return 'Australia';
  if (/\b(london|manchester|birmingham|leeds|glasgow|edinburgh|bristol|liverpool|sheffield|newcastle upon tyne|nottingham|cardiff|belfast|cambridge|oxford|reading|southampton|brighton|leicester|coventry|milton keynes|aberdeen|dundee)\b/i.test(l) && !/\b(ontario|canada|kentucky|\bky\b|\bon\b|united states|usa)\b/i.test(l)) return 'United Kingdom';
  if (/united kingdom|\bengland\b|\bscotland\b|(?<!new south )\bwales\b/i.test(l)) return 'United Kingdom';   // #670b: not "New South Wales"
  if (/australia/i.test(l)) return 'Australia';
  if (/germany|deutschland/i.test(l)) return 'Germany';
  if (/france/i.test(l)) return 'France';
  if (/india/i.test(l)) return 'India';
  if (/switzerland/i.test(l)) return 'Switzerland';
  if (/netherlands/i.test(l)) return 'Netherlands';
  if (/singapore/i.test(l)) return 'Singapore';
  if (/ireland/i.test(l)) return 'Ireland';
  return 'Unknown';
}
