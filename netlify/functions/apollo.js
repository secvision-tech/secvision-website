// Apollo.io API integration
const APOLLO_KEY = process.env.APOLLO_API_KEY;
const hdrs = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization' };

async function apolloFetch(endpoint, body) {

  var resp = await fetch('https://api.apollo.io/api/v1/' + endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': APOLLO_KEY },
    body: JSON.stringify(body)
  });
  if (!resp.ok) {
    var errText = await resp.text();
    throw new Error('Apollo ' + resp.status + ': ' + errText.slice(0, 300));
  }
  return resp.json();
}

exports.handler = async function(event) {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: hdrs, body: '' };
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers: hdrs, body: 'Method not allowed' };

  try {
    var body = JSON.parse(event.body || '{}');
    var action = body.action;

    // ===== #717: look a contact up in the source chosen in Add Contact =====
    // ACTION: websitePerson - read the company's own website (home, contact, about, team pages) for the person:
    // their title, their email, and the site's email pattern. No credits used.
    if (action === 'websitePerson') {
      var wName = String(body.name || '').trim(), wDom = String(body.domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/[\/?#].*$/, '');
      if (!wName) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Name required' }) };
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(wDom) || /^\d+(\.\d+){3}$/.test(wDom) || /(^|\.)(localhost|local|internal|lan)$/.test(wDom))
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ found: false, detail: 'No company website is saved for this company. Add the website first, or choose another source.' }) };
      var wPaths = ['', 'contact', 'contact-us', 'about', 'about-us', 'team', 'our-team', 'leadership', 'people', 'about/team', 'about/leadership', 'company/team'];
      var wGet = async function (path) {
        var ctl = new AbortController(), tm = setTimeout(function () { ctl.abort(); }, 4500);
        try {
          var r = await fetch('https://' + wDom + '/' + path, { redirect: 'follow', signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0 (compatible; SecVisionBusinessHunt/1.0)', 'Accept': 'text/html' } });
          if (!r.ok || !/html/i.test(r.headers.get('content-type') || '')) return null;
          var h = (await r.text()).slice(0, 700000);
          return { url: r.url || ('https://' + wDom + '/' + path), html: h };
        } catch (e) { return null; } finally { clearTimeout(tm); }
      };
      var wPages = (await Promise.all(wPaths.map(wGet))).filter(Boolean);
      if (!wPages.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ found: false, detail: 'The website ' + wDom + ' could not be read (blocked, slow or not reachable).' }) };
      var seenUrl = {}; wPages = wPages.filter(function (pg) { if (seenUrl[pg.url]) return false; seenUrl[pg.url] = 1; return true; });
      var wText = function (h) {
        return h.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->/gi, ' ').replace(/<a\b[^>]*href=["']mailto:([^"'?>]+)[^>]*>/gi, ' $1 | ').replace(/<[^>]+>/g, ' | ')
          .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&#64;|&commat;/g, '@').replace(/\s*\[at\]\s*|\s+\(at\)\s+/gi, '@').replace(/\s+/g, ' ');
      };
      var mailRx = /[a-z0-9][a-z0-9._%+-]*@[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi, base = wDom.split('.').slice(-2).join('.');
      var parts = wName.replace(/^(dr|mr|ms|mrs)\.?\s+/i, '').split(/\s+/), first = parts[0].toLowerCase(), last = parts[parts.length - 1].toLowerCase();
      var nameRx = new RegExp(parts.map(function (x) { return x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }).join('[\\s|,.]+'), 'i');
      var TITLE = /\b(chief|ceo|cto|cio|ciso|cfo|coo|president|founder|co-founder|owner|partner|principal|director|head|vp|vice president|manager|lead|recruiter|recruiting|talent|acquisition|sourcer|hr|human resources|officer|engineer|architect|analyst|consultant|specialist|executive|administrator|coordinator|advisor)\b/i;
      var siteMails = {}, hit = null;
      wPages.forEach(function (pg) {
        var t = wText(pg.html);
        (t.match(mailRx) || []).forEach(function (m) { m = m.toLowerCase().replace(/\.$/, ''); if (!/\.(png|jpe?g|gif|svg|webp|css|js)$/.test(m) && m.split('@')[1].indexOf(base) >= 0) siteMails[m] = 1; });
        var nm = nameRx.exec(t);
        if (nm && !(hit && hit.email)) {
          var win = t.slice(Math.max(0, nm.index - 250), nm.index + nm[0].length + 350);
          var after = t.slice(nm.index + nm[0].length, nm.index + nm[0].length + 160).split('|').map(function (x) { return x.trim().replace(/^[,\-–:]\s*/, ''); }).filter(Boolean);
          var title = after.filter(function (x) { return x.length >= 3 && x.length <= 70 && TITLE.test(x) && !/@/.test(x); })[0] || '';
          var near = (win.match(mailRx) || []).map(function (m) { return m.toLowerCase(); });
          var mine = near.filter(function (m) { var l = m.split('@')[0]; return (last.length > 2 && l.indexOf(last) >= 0) || (first.length > 2 && l.indexOf(first) >= 0); })[0] || '';
          hit = { page: pg.url, designation: title, email: mine };
        }
      });
      var allMails = Object.keys(siteMails);
      var generic = /^(info|contact|hello|sales|support|admin|careers?|jobs|hr|recruit(ing|ment)?|talent|office|team|enquir(y|ies)|inquir(y|ies)|marketing|press|media|billing|accounts?|help|service|noreply|no-reply|webmaster|privacy|legal)$/;
      var personal = allMails.filter(function (m) { return !generic.test(m.split('@')[0]); });
      // the site's own pattern, read from the personal addresses it publishes
      var pattern = '', suggested = '';
      if (!(hit && hit.email) && parts.length >= 2) {
        var dom = (personal[0] || allMails[0] || ('x@' + wDom)).split('@')[1];
        if (personal.some(function (m) { return /^[a-z]+\.[a-z]+$/.test(m.split('@')[0]); })) { pattern = 'first.last'; suggested = first + '.' + last + '@' + dom; }
        else if (personal.some(function (m) { return /^[a-z]+_[a-z]+$/.test(m.split('@')[0]); })) { pattern = 'first_last'; suggested = first + '_' + last + '@' + dom; }
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        found: !!hit, name: wName, designation: hit ? hit.designation : '', email: hit ? hit.email : '', page: hit ? hit.page : '',
        pagesRead: wPages.length, siteEmails: allMails.filter(function (m) { return generic.test(m.split('@')[0]); }).slice(0, 4),
        pattern: pattern, suggestedEmail: suggested.replace(/[^a-z0-9._@-]/g, '')
      }) };
    }

    // ACTION: linkedinPersonStart / linkedinPersonResult - LinkedIn people search for "name company" (Apify actor).
    // Gives the profile link and current title; LinkedIn does not give an email.
    if (action === 'linkedinPersonStart' || action === 'linkedinPersonResult') {
      var AT = process.env.APIFY_API_TOKEN, ACTOR = 'bebity~linkedin-premium-actor';
      if (!AT) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'LinkedIn search is not configured (APIFY_API_TOKEN not set)' }) };
      if (action === 'linkedinPersonStart') {
        var lName = String(body.name || '').trim(), lCo = String(body.company || '').trim();
        if (!lName) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Name required' }) };
        var sr = await fetch('https://api.apify.com/v2/acts/' + ACTOR + '/runs?token=' + AT, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'get-profiles', keywords: [(lName + ' ' + lCo).trim()], limit: 5, profileFields: ['experience'] }) });
        var sj = await sr.json().catch(function () { return {}; });
        if (!(sj.data && sj.data.id)) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'LinkedIn search could not be started' + (sj.error && sj.error.message ? ': ' + sj.error.message : ' (status ' + sr.status + ')') }) };
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ runId: sj.data.id, datasetId: sj.data.defaultDatasetId }) };
      }
      if (!/^[A-Za-z0-9]{6,40}$/.test(String(body.runId || '')) || !/^[A-Za-z0-9]{6,40}$/.test(String(body.datasetId || ''))) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'runId and datasetId required' }) };
      var st = await (await fetch('https://api.apify.com/v2/actor-runs/' + body.runId + '?token=' + AT)).json().catch(function () { return {}; });
      var status = (st.data && st.data.status) || 'UNKNOWN';
      if (status === 'RUNNING' || status === 'READY') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ pending: true }) };
      if (status !== 'SUCCEEDED') return { statusCode: 200, headers: hdrs, body: JSON.stringify({ found: false, detail: 'LinkedIn search did not finish (' + status + ').' }) };
      var items = await (await fetch('https://api.apify.com/v2/datasets/' + body.datasetId + '/items?token=' + AT + '&format=json&limit=10')).json().catch(function () { return []; });
      if (!Array.isArray(items)) items = [];
      var want = String(body.name || '').toLowerCase().replace(/[^a-z ]/g, '').split(/\s+/).filter(Boolean), co = String(body.company || '').toLowerCase().replace(/\b(inc|llc|ltd|corp|corporation|group|technologies|solutions|the)\b|[^a-z0-9 ]/g, ' ').trim().split(/\s+/)[0] || '';
      var best = null;
      items.forEach(function (it) {
        var full = ((it.firstName || '') + ' ' + (it.lastName || '')).trim() || it.fullName || it.name || '';
        var fl = full.toLowerCase(); if (!want.length || !want.every(function (w) { return fl.indexOf(w) >= 0; })) return;
        var exp = Array.isArray(it.experience) ? it.experience : [], cur = exp[0] || {};
        var blob = ((it.headline || '') + ' ' + (cur.companyName || cur.company || '') + ' ' + (it.companyName || '')).toLowerCase();
        var sc = (co && blob.indexOf(co) >= 0) ? 2 : 1;
        if (!best || sc > best.sc) best = { sc: sc, name: full, designation: cur.title || it.headline || '', linkedin: it.linkedinUrl || it.url || '', company: cur.companyName || cur.company || '', atCompany: sc === 2, location: it.location || it.geoLocationName || '' };
      });
      if (!best) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ found: false, detail: items.length ? 'LinkedIn returned ' + items.length + ' profile(s), none with this name.' : 'LinkedIn returned no profiles.' }) };
      delete best.sc; best.found = true;
      return { statusCode: 200, headers: hdrs, body: JSON.stringify(best) };
    }

    if (!APOLLO_KEY) return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: 'APOLLO_API_KEY not set' }) };

    // ACTION: searchPeople - find contacts at a company
    // Step 1: Find company domain via mixed_companies/search
    // Step 2: Search people via mixed_people/api_search with domain
    if (action === 'searchPeople') {
      var company = body.company || '';
      var domain = body.domain || '';
      var titles = body.titles || ['CISO', 'VP Security', 'Hiring Manager', 'HR Head', 'Recruiter', 'Talent Acquisition', 'SOC Manager', 'Security Director'];
      if (!company && !domain) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Company required' }) };

      // Step 1: Get company domain if not provided
      if (!domain) {
        try {
          var companyResult = await apolloFetch('mixed_companies/search', {
            q_organization_name: company, page: 1, per_page: 1
          });
          if (companyResult.organizations && companyResult.organizations.length) {
            domain = companyResult.organizations[0].primary_domain || '';
          }
        } catch(e) { /* proceed without domain */ }
      }

      // Step 2: Search people - try multiple strategies
      var data = null;
      var strategies = [];

      // Strategy 1: Search by domain + titles
      if (domain) {
        strategies.push({ q_organization_domains_list: [domain], person_titles: titles, page: 1, per_page: 15 });
      }
      // Strategy 2: Search by company keyword + titles
      strategies.push({ q_keywords: company, person_titles: titles, page: 1, per_page: 15 });
      // Strategy 3: Search by domain without title filter (broader)
      if (domain) {
        strategies.push({ q_organization_domains_list: [domain], page: 1, per_page: 15 });
      }
      // Strategy 4: Search by company keyword without title filter (broadest)
      strategies.push({ q_keywords: company, page: 1, per_page: 15 });

      for (var s = 0; s < strategies.length; s++) {
        try {
          data = await apolloFetch('mixed_people/api_search', strategies[s]);
          if (data && data.people && data.people.length > 0) break;
        } catch(e) { data = null; }
      }
      // All strategies failed or returned nothing (often Apollo credits exhausted, or no matches)
      if (!data) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({
          people: [], total: 0,
          warning: 'Apollo returned no data. This usually means Apollo API credits are exhausted, or no contacts matched. Try "Enrich from LinkedIn" or add contacts manually.'
        })};
      }
      var people = (data.people || []).map(function(p) {
        return {
          id: p.id || '',
          name: [p.first_name, p.last_name].filter(Boolean).join(' '),
          firstName: p.first_name || '',
          lastName: p.last_name || '',
          designation: p.title || p.headline || '',
          linkedin: p.linkedin_url || '',
          company: (p.organization && p.organization.name) || company,
          city: p.city || '',
          state: p.state || '',
          country: p.country || '',
          seniority: p.seniority || '',
          departments: (p.departments || []).join(', '),
          source: 'Apollo.io'
        };
      });

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        people: people,
        total: data.pagination ? data.pagination.total_entries : people.length,
        domain: domain
      })};
    }

    // ACTION: matchPerson - enrich a person to get email (1 credit)
    if (action === 'matchPerson') {
      var name = body.name || '';
      var company = body.company || '';
      var personId = body.personId || '';
      var domain = body.domain || '';
      var linkedinUrl = body.linkedinUrl || body.linkedin || '';
      if (!name && !personId && !linkedinUrl) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Name, LinkedIn URL, or person ID required' }) };

      var matchBody = {};
      // Best match: Apollo person ID, then LinkedIn URL (most reliable), then name+company
      if (personId) matchBody.id = personId;
      if (linkedinUrl) matchBody.linkedin_url = linkedinUrl;   // #367: LinkedIn URL is the strongest identifier
      var parts = name.trim().split(/\s+/);
      if (parts[0]) matchBody.first_name = parts[0];
      if (parts.length > 1) matchBody.last_name = parts.slice(1).join(' ');
      if (company) matchBody.organization_name = company;
      if (domain) matchBody.domain = domain;

      // #668: Apollo now rejects reveal_phone_number without a webhook_url (SEARCH.VALIDATION.WEBHOOK_URL_REQUIRED).
      // Phone reveal is async-only; we have no webhook, so request emails only (work + personal are returned inline).
      var data = await apolloFetch('people/match?reveal_personal_emails=true', matchBody);
      var p = data.person || {};
      if (!p.id) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ found: false, detail: 'No Apollo record matched' }) };

      // Apollo may return email as 'email_not_unlocked@domain.com' placeholder if not revealed
      var email = p.email && p.email.indexOf('email_not_unlocked') === -1 ? p.email : '';
      if (!email && Array.isArray(p.personal_emails) && p.personal_emails.length) email = p.personal_emails[0];   // #656
      var phone = '';
      if (p.phone_numbers && p.phone_numbers.length) phone = p.phone_numbers[0].sanitized_number || p.phone_numbers[0].raw_number || '';
      else if (p.contact && p.contact.phone_numbers && p.contact.phone_numbers.length) phone = p.contact.phone_numbers[0].sanitized_number || '';

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        found: true,
        name: [p.first_name, p.last_name].filter(Boolean).join(' ') || name,
        designation: p.title || '',
        email: email,
        phone: phone,
        emailStatus: p.email_status || '',
        linkedin: p.linkedin_url || linkedinUrl,
        company: (p.organization && p.organization.name) || company,
        city: p.city || '',
        country: p.country || ''
      })};
    }

    // ACTION: enrichCompany - get company details
    if (action === 'enrichCompany') {
      var company = body.company || '';
      var domain = body.domain || '';
      if (!company && !domain) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Company or domain required' }) };

      var org = null;

      // If explicit domain provided, enrich directly
      if (domain) {
        try {
          var data = await apolloFetch('organizations/enrich', { domain: domain });
          org = data.organization || null;
        } catch(e) {}
      }

      // Search by company name (don't guess domains)
      if (!org && company) {
        try {
          var sr = await apolloFetch('mixed_companies/search', { q_organization_name: company, page: 1, per_page: 3 });
          if (sr.organizations && sr.organizations.length) {
            // Find best matching org from results
            var stopWords = ['the','and','for','of','in','a','an','to','at','by','on','inc','llc','ltd','corp','co','group','company','technologies','solutions','services','consulting','international','global'];
            function getWords(name) {
              return (name || '').toLowerCase().replace(/[^a-z0-9\s]/g, '').split(/\s+/).filter(function(w) { return w.length > 2 && stopWords.indexOf(w) === -1; });
            }
            var searchWords = getWords(company);
            var bestOrg = null, bestScore = 0;
            sr.organizations.forEach(function(o) {
              var orgWords = getWords(o.name || '');
              var matches = 0;
              searchWords.forEach(function(w) { if (orgWords.indexOf(w) > -1) matches++; });
              var score = searchWords.length > 0 ? matches / searchWords.length : 0;
              if (score > bestScore) { bestScore = score; bestOrg = o; }
            });
            if (bestScore >= 0.4 && bestOrg) {
              org = bestOrg;
              // Enrich by domain for full details
              if (org.primary_domain) {
                try {
                  var enriched = await apolloFetch('organizations/enrich', { domain: org.primary_domain });
                  if (enriched.organization) org = enriched.organization;
                } catch(e) {}
              }
            } else {
              var foundNames = sr.organizations.map(function(o) { return o.name; }).join(', ');
              return { statusCode: 200, headers: hdrs, body: JSON.stringify({ company: company, size: '', notFound: true, mismatch: true, foundCompany: foundNames }) };
            }
          }
        } catch(e) {
          return { statusCode: 200, headers: hdrs, body: JSON.stringify({ company: company, size: '', notFound: true, error: e.message }) };
        }
      }

      if (!org) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ company: company, size: '', notFound: true }) };

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        company: org.name || company,
        domain: org.primary_domain || '',
        size: org.estimated_num_employees ? org.estimated_num_employees.toLocaleString() : '',
        industry: org.industry || '',
        website: org.website_url || org.primary_domain || '',
        linkedin: org.linkedin_url || '',
        founded: org.founded_year || '',
        country: org.country || '',
        city: org.city || '',
        logo: org.logo_url || '',
        description: (org.short_description || '').slice(0, 200)
      })};
    }

    return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Unknown action. Use searchPeople, matchPerson, or enrichCompany' }) };
  } catch(e) {
    console.error('Apollo error:', e);
    return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: e.message }) };
  }
};
