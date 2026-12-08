// #592: Engagement-model classifier — is this posting open to Corp-to-Corp (C2C) vendors?
// Pure regex, no LLM: runs at harvest (job-search.js / apify.js), on backfill (job-db.js) and is cheap
// enough to run on every save. Returns the verdict PLUS the phrase that decided it so the UI can show why.
//   model:      'C2C' | 'C2C-likely' | 'W2-contract' | 'Direct-hire' | 'Unknown'
//   offshoreOk: 'yes' | 'no' | 'unknown'
//   evidence:   short human-readable reason
var RX = {
  c2cExplicit: /\b(c2c|corp[\s-]*to[\s-]*corp|corp[\s-]*2[\s-]*corp|c2c\s*\/\s*w2|w2\s*\/\s*c2c|c2c\s*or\s*1099|1099\s*or\s*c2c|vendors?\s+(are\s+)?welcome|third[\s-]*party\s+vendors?\s+(are\s+)?(accepted|welcome|ok)|sub[\s-]*contract(or|ing)?s?\s+(are\s+)?(welcome|accepted|ok|allowed)|implementation\s+partner|prime\s+vendor|open\s+to\s+(all\s+)?vendors)\b/i,
  // #596: negations in any phrasing — "cannot subcontract or C2C", "not open to C2C", "C2C not accepted", "W2 only"
  c2cExcluded: /\b(w[\s-]?2\s*only|(no|not|non|cannot|can't|can\s+not|unable\s+to|not\s+able\s+to|without|excluding|excludes?|isn't|is\s+not|are\s+not|aren't|won't|will\s+not|do\s+not|don't|does\s+not|doesn't)\s+(\w+\s+){0,4}(c2c|corp[\s-]*to[\s-]*corp|corp[\s-]*2[\s-]*corp|sub[\s-]*contract\w*|third[\s-]*part(y|ies)|3rd[\s-]*part(y|ies)|vendors?|agencies|recruiters|1099)|(c2c|corp[\s-]*to[\s-]*corp|sub[\s-]*contract\w*|third[\s-]*party|vendors?)\s+(is|are|will\s+be|were)?\s*(not|never)\s+(accepted|allowed|permitted|considered|entertained|possible|available|an\s+option)|direct\s+(hire|employment)\s+only|must\s+be\s+(a\s+)?(us|u\.s\.)\s+citizen|(active\s+)?(secret|top\s+secret|ts\/sci|dod)\s+clearance\s+(required|is\s+required))\b/i,
  c2cLikely: /\b(staff\s+augmentation|staff\s+aug|t\s*&\s*m|time\s+and\s+materials|all\s+visas?\s+(accepted|ok|welcome)|h[\s-]?1b|ead|gc\s*\/\s*usc|usc\s*\/\s*gc|opt\s*\/\s*cpt|hourly\s+rate|rate\s*[:\-]\s*\$?\d|\$\s?\d{2,3}\s*\/\s*(hr|hour)|duration\s*[:\-]|\d+\s*(\+)?\s*months?\s+(contract|extension)|extension\s+possible|contract\s+to\s+hire|c2h)\b/i,
  w2Contract: /\b(contract[\s-]*to[\s-]*hire|c2h|cth\b|temp[\s-]*to[\s-]*(perm|hire)|w[\s-]?2\b(?![\s\/]*(\/|or|and)\s*(c2c|1099))|w2\s+contract|w-2\s+contract|contract\s+w2|on\s+our\s+w2|w2\s+hourly|benefits\s+eligible\s+contract)\b/i,
  directHire: /\b(direct\s+hire|permanent\s+(position|role|employee)|full[\s-]*time\s+employee|fte\b|salary\s*[:\-]|annual\s+salary|401\s*\(?k\)?|paid\s+time\s+off|\bpto\b|health\s+insurance|equity|stock\s+options|bonus\s+eligible)\b/i,
  offshoreYes: /\b(offshore|off-shore|remote\s*[\-–:]\s*india|from\s+india|india[\s-]*based|work\s+from\s+india|global\s+remote|remote\s*[\-–:]\s*(anywhere|worldwide|global)|any\s+location|ist\s+(overlap|hours|shift)|overlap\s+with\s+(us|est|pst|edt|pdt)|us\s+hours\s+overlap|night\s+shift\s+ist)\b/i,
  // #622/#623: US clearance / federal- or state-program signals (CJIS, background checks, nationwide) ⇒ US-person work, never offshoreable
  clearance: /\b(public\s+trust|(secret|top\s+secret|ts\/sci|dod|dhs|doe|government|security|federal)\s+clearance|clearance\s*[:\-]\s*[a-z]|(active|current|interim)\s+clearance|(obtain|hold|maintain)\s+(and\s+maintain\s+)?(a\s+|an\s+)?(\w+\s+){0,2}clearance|clearance\s+(is\s+)?required|federal\s+(program|contract|client|agency|cybersecurity|government)|fedramp|fisma|nist\s+800-53|u\.?s\.?\s+person(s)?\s+only|must\s+be\s+(a\s+)?u\.?s\.?\s+person|cjis|open\s+to\s+candidates\s+nationwide|nationwide\s+(candidates|remote)|state\s+of\s+[A-Z][a-z]+(\s+[A-Z][a-z]+)?\b|state\s+(agency|agencies|government)|(criminal|credit)\s+(and\s+(criminal|credit)\s+)?background\s+checks?|fingerprint)\b/i,
  // #622: an annual salary band ($70,000 - $90,000 / $70K-$90K / 70k-90k per year) with no hourly rate ⇒ salaried hire
  annualSalary: /(\$\s?\d{2,3},\d{3}(\.\d\d)?\s*(-|–|to)\s*\$?\s?\d{2,3},\d{3}(\.\d\d)?|\$\s?\d{2,3}\s?k\s*(-|–|to)\s*\$?\s?\d{2,3}\s?k\b|\d{2,3}k\s*(-|–|to)\s*\d{2,3}k\s*(per\s+)?(year|annum|yr|annually)|(per\s+year|per\s+annum|\/\s?(year|yr|annum)|annually))/i,
  hourly: /(\$\s?\d{2,3}(\.\d\d)?\s*(-|–|to)?\s*\$?\s?\d{0,3}\s*\/\s*(hr|hour)|per\s+hour|hourly)/i,
  // #635: presence requirements — local-only, hybrid, N days on-site — are never offshoreable
  presence: /\b(must\s+be\s+(a\s+)?local|local\s+(candidates?|resources?|consultants?)\s+only|locals?\s+only|candidates?\s+must\s+be\s+local|hybrid|\d+\s*(-|to)?\s*\d*\s*days?\s+(a|per)\s+(week|month)\s+(on-?site|in\s+(the\s+)?office)|on-?site\s+(\d+|one|two|three|four)\s+days?|(fully|100%)\s+on-?site|on-?site\s+only|in[\s-]office\s+(role|position|required))\b/i,
  // #635: company boilerplate that mentions offshore as a SERVICE LINE, not as a term of this job — stripped before offshoreYes runs
  offshoreBoilerplate: /\b(provider|providers|leader|leaders|specialist|specialists|company|firm)\s+(of|in)\s+[^.\n]{0,80}\b(offshore|nearshore|near\s*shore)\b[^.\n]*|\b(offshore|off-shore)(\s*,\s*|\s+and\s+|\s*\/\s*|\s+or\s+)(onshore|on-shore|nearshore|near\s*shore)\b[^.\n]*|\b(onshore|nearshore|near\s*shore)(\s*,\s*|\s+and\s+|\s*\/\s*|\s+or\s+)(offshore|off-shore)\b[^.\n]*|\b(offshore|nearshore)\s+(outsourcing|services|delivery|development\s+cent(er|re)s?|teams?|model|capabilit(y|ies))\b/gi,
  offshoreNo: /\b(visa[\s-]*independent|(usc|us\s+citizens?|green\s+card|gc)\s*(\/|or|and)?\s*(gc|green\s+card|usc|us\s+citizens?)?\s+only|no\s+(visa\s+)?sponsorship|(cannot|can't|unable\s+to|will\s+not|won't|do\s+not|does\s+not)\s+(provide\s+|offer\s+)?sponsor(ship)?|must\s+(be\s+)?(located|reside|residing|based)\s+in\s+(the\s+)?(us|u\.s\.|usa|united\s+states)|us[\s-]*based\s+only|remote\s*[\-–:(]\s*(us|usa|u\.s\.)\s*(only)?|anywhere\s+in\s+the\s+(us|usa|united\s+states)|no\s+offshore|onshore\s+only|work\s+authori[sz]ation\s+(in\s+the\s+)?(us|usa)\s+(required|is\s+required)|must\s+be\s+authori[sz]ed\s+to\s+work\s+in\s+the\s+(us|united\s+states)|(us|u\.s\.)\s+citizens?\s+(only|or\s+green\s+card))\b/i,
  // #697: the posting limits where the person may be ("fully remote within the U.S.", "must be located in the UK", a
  // "Located in the U.S." requirement bullet). Written to accept U.S. with dots, which the older patterns missed.
  withinCountry: /(?:(?:fully|100%|completely)\s+)?remote\s+(?:with)?in\s+(?:the\s+)?(?:u\.s\.a?\.?|usa?\b|united\s+states|u\.k\.?|uk\b|united\s+kingdom|canada|australia|germany|ireland|netherlands|europe(?:an\s+union)?|eu\b)|(?:must|should|needs?\s+to|required\s+to|candidates?)\s+(?:must\s+)?(?:be\s+)?(?:located|based|resid\w*|living|live)\s+(?:with)?in\s+(?:the\s+)?(?:u\.s\.a?\.?|usa?\b|united\s+states|u\.k\.?|uk\b|united\s+kingdom|canada|australia|germany|ireland|netherlands|europe(?:an\s+union)?|eu\b)|(?:^|[.;:\n•·*]\s*|-\s+)located\s+(?:with)?in\s+(?:the\s+)?(?:u\.s\.a?\.?|usa?\b|united\s+states|u\.k\.?|uk\b|united\s+kingdom|canada|australia|germany|ireland|netherlands|europe(?:an\s+union)?|eu\b)/i
};
function snippet(text, rx) { var m = text.match(rx); return m ? m[0].replace(/\s+/g, ' ').slice(0, 60) : ''; }
function classifyEngagement(job) {
  job = job || {};
  var text = [job.title, job.description, job.jobType, job.salary, job.eligibility, job.contractDuration].filter(Boolean).join(' \n ');
  var src = String(job.source || '').toLowerCase();
  var ctype = String(job.companyType || '');
  var model = 'Unknown', evidence = '', s;
  if ((s = snippet(text, RX.c2cExcluded))) { model = RX.directHire.test(text) && !/contract/i.test(job.jobType || '') ? 'Direct-hire' : 'W2-contract'; evidence = 'excludes vendors: "' + s + '"'; }
  else if ((s = snippet(text, RX.c2cExplicit))) { model = 'C2C'; evidence = '"' + s + '"'; }
  else if ((s = snippet(text, RX.w2Contract))) { model = 'W2-contract'; evidence = '"' + s + '"'; }
  else if ((s = snippet(text, RX.c2cLikely))) { model = 'C2C-likely'; evidence = '"' + s + '"'; }
  else if ((s = snippet(text, RX.annualSalary)) && !RX.hourly.test(text)) { model = 'Direct-hire'; evidence = 'annual salary: "' + s + '"'; }
  else if (/techfetch|dice|c2c|hotlist/.test(src)) { model = 'C2C-likely'; evidence = 'source: ' + (job.source || ''); }
  else if (/Staffing|Recruiting|Consulting/i.test(ctype) && /contract/i.test(job.jobType || '')) { model = 'C2C-likely'; evidence = 'contract role posted by ' + ctype + ' firm'; }
  else if ((s = snippet(text, RX.directHire)) && !/contract/i.test(job.jobType || '')) { model = 'Direct-hire'; evidence = '"' + s + '"'; }
  var offshoreOk = 'unknown', oe = '';
  var inIndia = /india/i.test(job.detectedCountry || '') || /india/i.test(job.location || '');
  if (!inIndia && (s = snippet(text, RX.clearance))) { offshoreOk = 'no'; oe = 'clearance/govt: "' + s + '"'; }
  else if (!inIndia && (s = snippet(text, RX.presence))) { offshoreOk = 'no'; oe = 'presence required: "' + s + '"'; }
  else if ((s = snippet(text, RX.offshoreNo)) || (!inIndia && (s = snippet(text.replace(RX.offshoreBoilerplate, ' '), RX.withinCountry)))) { offshoreOk = 'no'; oe = '"' + s + '"'; }
  else if ((s = snippet(text.replace(RX.offshoreBoilerplate, ' '), RX.offshoreYes))) { offshoreOk = 'yes'; oe = '"' + s + '"'; }
  else if (/india/i.test(job.detectedCountry || '') || /india/i.test(job.location || '')) { offshoreOk = 'yes'; oe = 'India-located posting'; }
  var c2h = isContractToHire(text);   // #702
  if (c2h && !inIndia && offshoreOk !== 'no' && !(offshoreOk === 'yes' && /\b(offshore|off-shore|india)\b/i.test(text))) { offshoreOk = 'no'; oe = 'contract-to-hire (client intends to hire as employee)'; }
  return { contractToHire: c2h, model: model, offshoreOk: offshoreOk, evidence: evidence + (oe ? (evidence ? ' · ' : '') + 'offshore ' + offshoreOk + ': ' + oe : '') };
}
// #616: many JDs carry the real city in the body ("Locations: Louisville", "Location: Plano, TX") while the
// job-board location field only says the country. Returns the city string or ''.
function extractJdLocation(desc) {
  var t = String(desc || '').slice(0, 4000);
  var lines = t.split(/\r?\n|\s*\|\s*|\s·\s/);
  for (var i = 0; i < lines.length; i++) {
    var m = lines[i].match(/^\s*(?:job\s+|work\s+)?locations?\s*[:\-–]\s*(.+)$/i);
    if (!m) continue;
    var loc = m[1].replace(/\(.*?\)/g, ' ').replace(/\b(hybrid|onsite|on-site|remote|100%|only|preferred)\b/gi, ' ').replace(/\s+/g, ' ').trim().replace(/[.,;\s]+$/, '');
    if (!loc || /^(anywhere|usa|us|u\.s\.|united states|india|multiple|various|tbd|n\/a)$/i.test(loc)) continue;
    if (loc.length > 60) loc = loc.slice(0, 60);
    return loc;
  }
  return '';
}
function isBareLocation(loc) { return !String(loc || '').trim() || /^(remote|hybrid|anywhere|usa|us|u\.s\.|united states|united states of america|india|uk|united kingdom|canada|worldwide|global|n\/a)$/i.test(String(loc).trim()); }

// ---------------------------------------------------------------------------
// #636: AI classification — one Haiku call per job, strict JSON out. The regex classifier above stays as the
// instant placeholder at harvest and as the fallback when the API is unavailable; this is the authority.
// Requirement paragraphs outrank company boilerplate ("global provider of offshore outsourcing" is not a
// term of the job). offshoreOk is DERIVED here from workMode/locality/workAuth/clearance so fields never
// contradict each other.
// ---------------------------------------------------------------------------
var AI_MODEL = 'claude-haiku-4-5-20251001';
var AI_PROMPT = [
  'You classify a job posting for a staffing agency that supplies India-based remote cybersecurity consultants to US/EU clients.',
  'Read the posting and return ONLY a JSON object (no prose, no code fence) with exactly these keys:',
  '{',
  '  "engagementModel": "C2C" | "C2C-likely" | "W2-contract" | "Direct-hire" | "Expert-gig" | "Unknown",',
  '  "workMode": "remote" | "hybrid" | "onsite" | "unknown",',
  '  "locality": "none" | "must-be-local" | "state-residents" | "nationwide-US" | "country-only",',
  '  "workAuth": "none" | "usc-only" | "usc-gc" | "no-sponsorship" | "visa-independent" | "any-visa",',
  '  "clearance": "none" | "public-trust" | "secret" | "ts-sci" | "cjis" | "other",',
  '  "payType": "hourly" | "annual" | "per-task" | "none",',
  '  "offshoreStated": "yes" | "nearshore" | "no" | "unstated",',
  '  "jdCity": "<city, state/country named as the work location in the body, or empty>",',
  '  "technologies": ["<up to 12 specific products, platforms, standards or services the posting names, e.g. Amazon Security Lake, OCSF, Splunk ES, Microsoft Sentinel, CrowdStrike, Zscaler ZPA, Terraform, CyberArk; include programming/scripting languages the posting names such as Python, Java, .NET, JavaScript, C++, Bash, PowerShell — most specific first; no generic words like security, cloud, tools>"],',
  '  "domain": "soc-operations" | "detection-engineering" | "siem-engineering" | "cloud-security" | "cloud-architecture" | "iam-pam" | "appsec-devsecops" | "grc-compliance" | "network-security" | "vulnerability-mgmt" | "threat-intel-hunting" | "incident-response" | "ot-ics" | "data-security" | "security-architecture" | "other",',
  '  "confidence": <0.0-1.0>,',
  '  "evidence": ["<verbatim quote>", "<verbatim quote>", "<up to 5 verbatim quotes>"]',
  '}',
  'Rules:',
  '- Only the REQUIREMENTS of this job count. Ignore "About the company" boilerplate: a firm that "provides offshore/nearshore outsourcing" says nothing about whether THIS seat can be offshore.',
  '- engagementModel: "C2C" when corp-to-corp / vendors / subcontractors / all visas are explicitly welcome; "W2-contract" ONLY when the text itself says W2 / W-2 only, contract-to-hire, CTH, temp-to-perm, or explicitly refuses subcontracting or C2C; "Direct-hire" for permanent or salaried employment (annual salary band, benefits, 401k, PTO) even if the board tags it "Contract"; "Expert-gig" for AI-training / data-labelling / expert-grading platforms paid per task or hour to individuals; "C2C-likely" for a contract role from a staffing or consulting firm with hourly rate or duration but no explicit vendor language; otherwise "Unknown".',
  '- Never infer engagement terms from the company name or its reputation (e.g. "large staffing firms usually use W2"). If no sentence states the terms, answer "Unknown". "Unknown" is a correct and expected answer.',
  '- workMode: "hybrid" if any days on-site are required; "onsite" ONLY if the text says on-site / in-office / in-person / at the client location is required; "remote" only if the role is fully remote. A city or address alone, with no statement about remote or on-site, is "unknown".',
  '- locality: "must-be-local" for "candidate must be local" / "locals only"; "state-residents" for residency in a named state; "nationwide-US" for "anywhere in the US" / "open to candidates nationwide" / "remote - US" / "fully remote within the U.S." / "located in the U.S."; "country-only" when the posting restricts to a named country other than the US; else "none".',
  '- evidence: up to 5 verbatim quotes. Include the exact sentence behind EVERY restriction you set (locality, workAuth, clearance, offshoreStated, W2 / C2C terms), copied word for word from the posting.',
  '- clearance: any government clearance, Public Trust, CJIS, or "must be able to obtain a clearance" counts. State or federal program work with background checks beyond a routine check -> "other".',
  '- payType: "annual" when a yearly salary figure is given (e.g. $90,000 - $120,000, $85K/yr, per annum); "hourly" for $/hr; "per-task" for per-task/per-item payment.',
  '- offshoreStated: "yes" only if the REQUIREMENT says offshore / India-based / global remote / work from anywhere / any location is acceptable; "nearshore" if it welcomes only nearshore, nearby-country or same-region candidates and does not say offshore (nearshore is NOT offshore); "no" if it says US-based only, must reside in the US, no offshore, onshore only; else "unstated".',
  '- technologies: exact product/standard names as written in the posting (keep version numbers like OCSF v1.5); include cloud services (AWS Glue, Athena, CloudWatch), security platforms, IaC and scripting only if named. Empty array if none.',
  '- domain: the single best label for what the role mainly does.',
  '- evidence: up to 3 short verbatim quotes (under 100 characters each), one for each decisive field. Prefer the sentence that decided workMode/locality/clearance. Inside a quote, replace any double-quote character with a single quote so the JSON stays valid.',
  '- If the posting is in India (location in India), answer the same fields literally; do not reason about offshoring.',
  'Posting follows.'
].join('\n');

function deriveOffshore(c, job) {
  var inIndia = /india/i.test(String((job && job.detectedCountry) || '') + ' ' + String((job && job.location) || ''));
  if (inIndia) return { offshoreOk: 'yes', why: 'India-located posting' };
  if (c.clearance && c.clearance !== 'none') return { offshoreOk: 'no', why: 'clearance: ' + c.clearance };
  if (c.workMode === 'onsite' || c.workMode === 'hybrid') return { offshoreOk: 'no', why: 'work mode: ' + c.workMode };
  if (c.locality === 'must-be-local' || c.locality === 'state-residents' || c.locality === 'nationwide-US' || c.locality === 'country-only') return { offshoreOk: 'no', why: 'locality: ' + c.locality };
  if (c.workAuth === 'usc-only' || c.workAuth === 'usc-gc' || c.workAuth === 'visa-independent') return { offshoreOk: 'no', why: 'work authorization: ' + c.workAuth };
  if (c.offshoreStated === 'no') return { offshoreOk: 'no', why: 'posting says US/onshore only' };
  if (c.payType === 'annual' && c.engagementModel === 'Direct-hire') return { offshoreOk: 'no', why: 'salaried employee hire' };
  // #694: "nearshore candidates welcome" means nearby countries, not offshore - leave the verdict open so the match carries the confirm-offshore flag
  if (c.offshoreStated === 'nearshore') return { offshoreOk: 'unknown', why: 'posting welcomes nearshore only, offshore not stated' };
  if (c.offshoreStated === 'yes') return { offshoreOk: 'yes', why: 'posting accepts offshore' };
  if (c.workAuth === 'any-visa') return { offshoreOk: 'yes', why: 'all visas accepted' };
  return { offshoreOk: 'unknown', why: '' };
}

// #636c: JSON.parse first; if the model's verbatim quotes broke the JSON (unescaped double quotes are the usual
// culprit), recover the scalar fields one by one and the evidence strings loosely instead of failing the job.
function parseLoose(src) {
  try { return JSON.parse(src); } catch (e) {}
  var c = {};
  ['engagementModel', 'workMode', 'locality', 'workAuth', 'clearance', 'payType', 'offshoreStated', 'jdCity', 'domain'].forEach(function (k) {
    var mm = src.match(new RegExp('"' + k + '"\\s*:\\s*"([^"\\n]*)"')); if (mm) c[k] = mm[1];
  });
  var cf = src.match(/"confidence"\s*:\s*([0-9.]+)/); if (cf) c.confidence = parseFloat(cf[1]);
  var tk = src.match(/"technologies"\s*:\s*\[([\s\S]*?)\]/);
  if (tk) c.technologies = tk[1].split(/"\s*,\s*"/).map(function (q) { return q.replace(/^\s*"/, '').replace(/"\s*$/, '').trim(); }).filter(Boolean).slice(0, 12);
  var ev = src.match(/"evidence"\s*:\s*\[([\s\S]*?)\]\s*\}?\s*$/);
  if (ev) {
    // split on `", "` boundaries rather than every quote, so an inner quote doesn't fragment a sentence
    c.evidence = ev[1].split(/"\s*,\s*"/).map(function (q) { return q.replace(/^\s*"/, '').replace(/"\s*$/, '').trim(); }).filter(Boolean).slice(0, 5);
  }
  if (!c.engagementModel) throw new Error('unrecoverable JSON');
  return c;
}
// #636d: a restrictive label survives only if the model's own evidence (or, failing that, the JD text) contains
// words that justify it. Haiku fills every field; this stops "W2-contract" on a posting that never says W2,
// "usc-only" with no citizenship sentence, and "must-be-local" because a city was mentioned.
var VERIFY = {
  w2: /\bw[\s-]?2\b|contract[\s-]*to[\s-]*hire|\bc2h\b|\bcth\b|temp[\s-]*to[\s-]*(perm|hire)|(no|not|cannot|can't|without)\s+(\w+\s+){0,3}(c2c|corp|sub[\s-]*contract|third[\s-]*part|vendor|1099)|fixed[\s-]*term|our\s+employee|employee\s+of|inside\s+ir35|payroll/i,
  c2c: /\bc2c\b|corp[\s-]*to[\s-]*corp|corp[\s-]*2[\s-]*corp|vendors?|sub[\s-]*contract|implementation\s+partner|all\s+visas|own\s+(llc|corporation|company)|1099/i,
  auth: /citizen|green\s*card|\bgc\b|\busc\b|sponsor|visa|work\s+authori|eligib\w*\s+to\s+work|right\s+to\s+work|permanent\s+resident|national(s|ity)|clearance|security\s+check|ead\b|opt\b|h-?1b/i,
  local: /\blocal|resid|commut|relocat|based\s+in|located\s+(with)?in|(with)?in\s+the\s+(u\.s\.|united\s+states|u\.k\.)|must\s+(live|be\s+located)|within\s+\d+\s*(miles|km|hours?)|nationwide|anywhere\s+in\s+the\s+(us|usa|united\s+states)|remote\s*[-–:(]\s*(us|usa)\b|us[\s-]*based|in\s+the\s+(us|usa|united\s+states)\s+only/i,
  clearance: /clearance|public\s+trust|cjis|polygraph|vetting|bpss|\bsc\b|\bdv\b|secret|ts\/sci|security\s+check|background\s+(investigation|check)|dod|federal|government|baseline|nv1|nv2|reliability\s+status/i,
  // #694: words that actually state offshore / any-location delivery ("nearshore" deliberately absent)
  offshoreTrue: /\b(offshore|off-shore|india|global(ly)?\s+remote|remote\s*[\-–:(]\s*(anywhere|worldwide|global)|work\s+from\s+anywhere|anywhere\s+in\s+the\s+world|any\s+(location|country)|worldwide|location[\s-]*independent|ist\s+(overlap|hours|shift)|overlap\s+with\s+(us|est|pst|edt|pdt)|us\s+hours\s+overlap|all\s+visas)\b/i,
  nearshore: /\bnear[\s-]*shore\b/i,
  onsite: /on-?site|in[\s-]office|in[\s-]person|at\s+the\s+(client|office|site)|office\s+based|site[\s-]based|hybrid|days?\s+(a|per)\s+(week|fortnight|month)|remote\s+flag:\s*(no|hybrid)|workplace\s*type/i
};
// #697: does one of the model's evidence quotes (a) really occur in the posting and (b) name a country together with a
// location word? An invented restriction has no real sentence behind it, so this keeps the anti-hallucination purpose
// of the check without depending on a fixed list of phrasings.
var US_TOKEN = /u\.s\.|\busa?\b|united\s+states/i;
var PLACE_CS = /\bU\.?S\.?A?\b\.?|United States|America\b/;   // case-sensitive on purpose: "us" the pronoun must not count
var PLACE_I = /\b(u\.k\.|uk|united\s+kingdom|britain|canada|australia|new\s+zealand|germany|france|ireland|netherlands|europe(an\s+union)?|eu|india|singapore)\b/i;
var PLACE_WORD = /remote|locat|based|within|resid|only|must|eligib|authori[sz]|nationwide|anywhere|candidates?/i;
function normQ(t) { return String(t || '').toLowerCase().replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/\s+/g, ' ').trim(); }
function quoteBacksPlace(evidence, desc) {
  var d = normQ(desc);
  return (Array.isArray(evidence) ? evidence : []).some(function (q) {
    q = String(q || ''); var nq = normQ(q).replace(/^["']+|["'.]+$/g, '');
    return nq.length >= 15 && d.indexOf(nq) >= 0 && (PLACE_CS.test(q) || PLACE_I.test(q)) && PLACE_WORD.test(q);
  });
}
// #696: the posting is closed to supply through another firm: "W-2 only", "no C2C", "we do not work with third-party
// firms". Only meaningful when the engagement itself is W2 or direct hire.
function isVendorClosed(model, text) { return /^(W2-contract|Direct-hire)$/.test(String(model || '')) && RX.c2cExcluded.test(String(text || '')); }
// #694: "offshore yes" must rest on words that state offshore or any-location delivery. A posting that only welcomes
// nearshore candidates becomes "nearshore"; one with neither becomes "unstated". Company boilerplate is ignored.
function recheckOffshoreStated(stated, text, adjusted) {
  if (stated !== 'yes' && stated !== 'nearshore') return stated;
  var body = String(text || '').replace(RX.offshoreBoilerplate, ' ');
  if (stated === 'yes' && !VERIFY.offshoreTrue.test(body)) {
    if (adjusted) adjusted.push('offshore unsupported');
    return VERIFY.nearshore.test(body) ? 'nearshore' : 'unstated';
  }
  if (stated === 'nearshore' && !VERIFY.nearshore.test(body)) { if (adjusted) adjusted.push('nearshore unsupported'); return 'unstated'; }
  return stated;
}
// #694: re-check a job that was classified before this rule existed, from its stored fields (no AI call).
// Returns null when nothing changes, else the fields to $set.
function reverifyOffshoreJob(job) {
  var det = (job && job.engagementDetail) || {};
  if (!job || job.offshoreOk !== 'yes' || det.offshoreStated !== 'yes') return null;
  var adj = [], text = String(job.engagementEvidence || '').replace(/offshore yes \(posting accepts offshore\)/i, ' ') + ' \n ' + String(job.description || '').replace(/<[^>]+>/g, ' ');
  var stated = recheckOffshoreStated('yes', text, adj);
  if (stated === 'yes') return null;
  var c = { clearance: det.clearance, workMode: det.workMode || job.workMode, locality: det.locality, workAuth: det.workAuth, payType: det.payType, engagementModel: job.engagementModel, offshoreStated: stated };
  var d = deriveOffshore(c, job);
  if (d.offshoreOk === 'yes') return null;   // still yes on other grounds (India-located, all visas)
  var ev = String(job.engagementEvidence || '').replace(/offshore yes \(posting accepts offshore\)/i, 'offshore ' + d.offshoreOk + (d.why ? ' (' + d.why + ')' : ''));
  if (ev.indexOf('offshore unsupported') < 0) ev += ' · [verified: offshore unsupported]';
  return { offshoreOk: d.offshoreOk, engagementEvidence: ev, 'engagementDetail.offshoreStated': stated };
}
// #696/#697: everything the "Re-check saved jobs" button corrects on one job, from stored text only (no AI call).
// Returns { set, tags } - set is null when nothing changes.
function recheckSavedJob(job) {
  job = job || {};
  var set = {}, tags = [];
  var det = job.engagementDetail || {};
  var text = String(job.title || '') + ' \n ' + String(job.description || '').replace(/<[^>]+>/g, ' ');
  var body = text.replace(RX.offshoreBoilerplate, ' ');
  var inIndia = /india/i.test(String(job.detectedCountry || '') + ' ' + String(job.location || ''));
  // (a) country-limited posting that was left offshore-unknown / yes
  var wc = !inIndia && job.offshoreOk !== 'no' ? body.match(RX.withinCountry) : null;
  if (wc && !(job.offshoreOk === 'yes' && /\b(offshore|off-shore|india)\b/i.test(body))) {
    var snip = wc[0].replace(/\s+/g, ' ').replace(/^[.;:•·*\-\s]+/, '').slice(0, 60);
    set.offshoreOk = 'no';
    set['engagementDetail.locality'] = US_TOKEN.test(wc[0]) ? 'nationwide-US' : 'country-only';
    set.engagementEvidence = String(job.engagementEvidence || '').replace(/ · offshore (yes|unknown)( \([^)]*\))?/i, '') + ' · offshore no (posting limits location: "' + snip + '") · [re-checked]';
    tags.push('usOnly');
  } else {
    // (b) "offshore OK" that rested only on "nearshore"
    var ro = reverifyOffshoreJob(job);
    if (ro) { Object.assign(set, ro); tags.push('nearshore'); }
  }
  // (d) #702 contract-to-hire: label it, and it cannot be delivered from offshore
  var c2h = isContractToHire(text);
  if (c2h !== !!job.contractToHire) set.contractToHire = c2h;
  if (c2h) {
    var offNow = set.offshoreOk || job.offshoreOk;
    if (!inIndia && offNow !== 'no' && !(offNow === 'yes' && /\b(offshore|off-shore|india)\b/i.test(body))) {
      set.offshoreOk = 'no';
      set.engagementEvidence = String(set.engagementEvidence || job.engagementEvidence || '').replace(/ · offshore (yes|unknown)( \([^)]*\))?/i, '') + ' · offshore no (contract-to-hire: client intends to hire as employee) · [re-checked]';
      tags.push('c2hOffshore');
    }
    if (set.contractToHire) tags.push('c2h');
  }
  // (c) closed to third-party firms
  var vc = isVendorClosed(job.engagementModel, text + ' ' + String(job.engagementEvidence || ''));
  if (vc !== !!job.vendorClosed) { set.vendorClosed = vc; if (vc) tags.push('closed'); }
  return { set: Object.keys(set).length ? set : null, tags: tags };
}
function verifyAgainstEvidence(c, desc) {
  var ev = (Array.isArray(c.evidence) ? c.evidence : []).map(String).join(' \n ');
  var all = ev + ' \n ' + String(desc || '');
  var inEv = function (rx) { return rx.test(ev); }, inAll = function (rx) { return rx.test(all); };
  c._adjusted = [];
  if (c.engagementModel === 'W2-contract' && !inAll(VERIFY.w2)) { c.engagementModel = /staffing|recruit|consult/i.test(desc) || c.payType === 'hourly' ? 'C2C-likely' : 'Unknown'; c._adjusted.push('W2 unsupported'); }
  if (c.engagementModel === 'C2C' && !inAll(VERIFY.c2c)) { c.engagementModel = 'C2C-likely'; c._adjusted.push('C2C unsupported'); }
  if (c.workAuth && c.workAuth !== 'none' && !inAll(VERIFY.auth)) { c.workAuth = 'none'; c._adjusted.push('workAuth unsupported'); }
  // #697: a locality restriction also stands when the model's own quote is really in the posting and names a place
  if (c.locality && c.locality !== 'none' && !inAll(VERIFY.local) && !quoteBacksPlace(c.evidence, desc)) { c.locality = 'none'; c._adjusted.push('locality unsupported'); }
  // #697: and the reverse - the posting plainly limits the country but the model left locality empty
  if (!c.locality || c.locality === 'none') {
    var wc = String(desc || '').replace(RX.offshoreBoilerplate, ' ').match(RX.withinCountry);
    if (wc) { c.locality = US_TOKEN.test(wc[0]) ? 'nationwide-US' : 'country-only'; c._adjusted.push('locality from posting text'); }
  }
  if (c.clearance && c.clearance !== 'none' && !inAll(VERIFY.clearance)) { c.clearance = 'none'; c._adjusted.push('clearance unsupported'); }
  if ((c.workMode === 'onsite' || c.workMode === 'hybrid') && !inAll(VERIFY.onsite)) { c.workMode = 'unknown'; c._adjusted.push('workMode unsupported'); }
  c.offshoreStated = recheckOffshoreStated(c.offshoreStated, all, c._adjusted);   // #694
  return c;
}
// Returns {model, offshoreOk, evidence, ai:{...}} or null when the API is not configured / fails.
async function classifyEngagementAI(job, opts) {
  opts = opts || {};
  var key = opts.apiKey || process.env.ANTHROPIC_API_KEY;
  if (!key) return null;
  var desc = String(job.description || '').replace(/<[^>]+>/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 9000);
  if (!desc && !job.title) return null;
  var header = [
    'Title: ' + (job.title || ''), 'Company: ' + (job.company || ''), 'Company type: ' + (job.companyType || ''),
    'Board location: ' + (job.location || ''), 'Country: ' + (job.detectedCountry || ''), 'Board job type: ' + (job.jobType || ''),
    'Board remote flag: ' + (job.remote || job.workType || ''), 'Salary/rate field: ' + (job.salary || ''), 'Duration field: ' + (job.contractDuration || ''),
    'Source: ' + (job.source || '')
  ].join('\n');
  header = 'Board metadata (not part of the posting text; quote it only if the posting itself is silent):\n' + header;
  var body = JSON.stringify({ model: AI_MODEL, max_tokens: 700, temperature: 0, system: AI_PROMPT,
    messages: [{ role: 'user', content: header + '\n\n---\n' + desc }] });
  // #636b: retry on rate-limit / overload / timeout with backoff (429, 529, 5xx, abort)
  var attempts = opts.attempts || 3, lastErr = null, data = null;
  for (var at = 0; at < attempts && !data; at++) {
    var ctrl = new AbortController();
    var tmo = setTimeout(function () { ctrl.abort(); }, opts.timeoutMs || 15000);
    try {
      var resp = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
        body: body
      });
      if (!resp.ok) {
        var et = ''; try { et = (await resp.text()).slice(0, 160); } catch (e) {}
        lastErr = 'HTTP ' + resp.status + (et ? ' ' + et : '');
        if (resp.status === 429 || resp.status === 529 || resp.status >= 500) { await new Promise(function (r) { setTimeout(r, 1200 * (at + 1) + Math.random() * 600); }); continue; }
        break;   // 400/401/403: retrying won't help
      }
      data = await resp.json();
    } catch (e) {
      lastErr = (e && e.name === 'AbortError') ? 'timeout' : String(e && e.message || e);
      await new Promise(function (r) { setTimeout(r, 800 * (at + 1)); });
    } finally { clearTimeout(tmo); }
  }
  if (!data) { if (opts.errors) opts.errors.push(lastErr || 'unknown'); return null; }
  try {
    var txt = (data.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('').trim();
    txt = txt.replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/, '').trim();
    var m = txt.match(/\{[\s\S]*\}/); if (!m) throw new Error('no JSON');
    var c = parseLoose(m[0]);
    var MODELS = ['C2C', 'C2C-likely', 'W2-contract', 'Direct-hire', 'Expert-gig', 'Unknown'];
    if (MODELS.indexOf(c.engagementModel) < 0) c.engagementModel = 'Unknown';
    c = verifyAgainstEvidence(c, desc);   // #636d
    var d = deriveOffshore(c, job);
    var c2hAI = isContractToHire((job.title || '') + ' ' + desc);   // #702
    if (c2hAI && d.offshoreOk !== 'no' && !/india/i.test(String(job.detectedCountry || '') + ' ' + String(job.location || '')) && c.offshoreStated !== 'yes') d = { offshoreOk: 'no', why: 'contract-to-hire: client intends to hire as employee' };
    var ev = (Array.isArray(c.evidence) ? c.evidence : []).filter(Boolean).map(function (q) { return '"' + String(q).replace(/\s+/g, ' ').slice(0, 90) + '"'; }).join(' · ');
    var tags = [c.workMode && c.workMode !== 'unknown' ? c.workMode : '', c.locality && c.locality !== 'none' ? c.locality : '', c.clearance && c.clearance !== 'none' ? 'clearance:' + c.clearance : '', c.workAuth && c.workAuth !== 'none' ? c.workAuth : '', c.payType && c.payType !== 'none' ? c.payType : ''].filter(Boolean).join(', ');
    return {
      vendorClosed: isVendorClosed(c.engagementModel, (Array.isArray(c.evidence) ? c.evidence.join(' ') : '') + ' ' + (job.title || '') + ' ' + desc),   // #696
      contractToHire: c2hAI,
      model: c.engagementModel, offshoreOk: d.offshoreOk,
      evidence: 'AI: ' + (tags || 'no restrictions found') + (d.why ? ' · offshore ' + d.offshoreOk + ' (' + d.why + ')' : '') + (ev ? ' · ' + ev : '') + (c._adjusted && c._adjusted.length ? ' · [verified: ' + c._adjusted.join(', ') + ']' : ''),
      ai: { workMode: c.workMode || 'unknown', locality: c.locality || 'none', workAuth: c.workAuth || 'none', clearance: c.clearance || 'none', payType: c.payType || 'none', offshoreStated: c.offshoreStated || 'unstated', jdCity: String(c.jdCity || '').slice(0, 60), confidence: typeof c.confidence === 'number' ? c.confidence : null,
            technologies: (Array.isArray(c.technologies) ? c.technologies : []).map(function (t) { return String(t).trim().slice(0, 40); }).filter(Boolean).slice(0, 12), domain: String(c.domain || 'other').slice(0, 30), model: AI_MODEL, at: new Date() }
    };
  } catch (e) {
    if (opts.errors) opts.errors.push('parse: ' + String(e && e.message || e));
    return null;
  }
}
// Fields to $set on a job doc from an AI result
function aiSetFields(r, job) {
  var set = { engagementModel: r.model, offshoreOk: r.offshoreOk, engagementEvidence: r.evidence, engagementAI: true, workMode: r.ai.workMode, engagementDetail: r.ai, domain: r.ai.domain || 'other', vendorClosed: !!r.vendorClosed, contractToHire: !!r.contractToHire };
  // #641: specific technologies from the JD. The keyword extractor often leaves tools as "AWS, Azure" for a JD
  // full of Security Lake / OCSF / Glue — merge the AI list in (AI first, then whatever was there), de-duplicated.
  if (r.ai.technologies && r.ai.technologies.length) {
    set.toolsAI = r.ai.technologies.join(', ');
    var have = String((job && job.tools) || '').split(/,\s*/).map(function (t) { return t.trim(); }).filter(function (t) { return t && !/see details/i.test(t); });
    var seen = {}, merged = [];
    r.ai.technologies.concat(have).forEach(function (t) { var k = t.toLowerCase().replace(/[^a-z0-9]+/g, ''); if (!k || seen[k]) return; seen[k] = 1; merged.push(t); });
    set.tools = merged.slice(0, 18).join(', ');
    if (have.length) set.toolsOrig = have.join(', ');
  }
  return set;
}

// #682: is this posting a contract engagement? Typed Contract/Temporary/Freelance, or a contract engagement model, or an
// explicit contract signal in the text — hourly rate, C2C / W2 / 1099, contract-to-hire, "N months contract". A plain
// "Full-time" with none of these is a permanent role and is dropped by the automated harvest.
var RX_CONTRACT_SIGNAL = /\b(?:c2c|corp[\s-]*to[\s-]*corp|w-?2\b|1099|contract[\s-]*(?:to[\s-]*hire|role|position|basis|opportunity|assignment|engagement|term|length|duration|rate)|on\s+(?:a\s+)?contract|(?:\d{1,2}\+?|six|twelve)\s*[-–]?\s*(?:\d{1,2})?\s*months?\s*(?:\+\s*)?(?:contract|engagement|assignment|project|extension)|hourly\s+rate|per\s+hour|\/\s*h(?:ou)?r\b|\$\s?\d{2,3}\s*(?:-|–|to)?\s*\$?\d{0,3}\s*(?:\/|per)\s*h|freelance|zzp|interim|contractor)\b/i;
function isContractPosting(job) {
  job = job || {};
  var jt = String(job.jobType || job.contractType || '');
  if (/contract|temporary|freelance|contractor/i.test(jt)) return true;
  var m = String(job.engagementModel || '');
  if (!m) { try { m = classifyEngagement(job).model; } catch (e) { m = ''; } }
  if (/^(?:C2C|C2C-likely|W2-contract|Expert-gig)$/.test(m)) return true;
  var text = [job.title, job.salary, job.contractDuration, job.eligibility, String(job.description || '').slice(0, 6000)].filter(Boolean).join(' \n ');
  return RX_CONTRACT_SIGNAL.test(text);
}
// #687: stricter relevance for the automated harvest (precision over recall — a human never sees these before they are
// classified and queued). The title must name a security role or technology; a generic title is admitted only when the
// description carries 4+ operational security signals ("SOC 2" boilerplate does not count). Known AI-training / gig
// marketplaces that flood LinkedIn with "Remote (Worldwide)" postings are excluded by company name.
var RX_SEC_TITLE = /\b(?:soc\b|siem|xdr|edr|mdr|mssp|cyber\w*|infosec|information\s*security|security\s*(?:analyst|engineer|architect|consultant|operations|specialist|administrator|manager|director|lead|researcher|officer|expert|sme|professional|advisor|advisory|assurance|testing|tester|automation|platform|tooling|product|program)|(?:network|cloud|application|app|product|platform|endpoint|identity|data|ot|ics|iot|enterprise|it|infrastructure|offensive|defensive|email|cloud\s*native|container)\s*security|detection\s*(?:and|&)\s*response|threat\s*(?:hunt|intel|detect|analys)|incident\s*respon|forensic|dfir|penetration|pen\s*test|pentest|red\s*team|blue\s*team|purple\s*team|vulnerab|appsec|devsecops|zero\s*trust|sase|sse\b|grc\b|iam\b|pam\b|identity\s*(?:and|&)\s*access|entra|okta|sailpoint|cyberark|ping\s*identity|dlp\b|data\s*loss|crowdstrike|sentinel(?:one)?|splunk|qradar|palo\s*alto|fortinet|fortigate|zscaler|netskope|firewall|proofpoint|tenable|qualys|rapid7|wiz\b|prisma|defender|intune|ciso|security\s*clearance\s*officer|privacy\s*(?:engineer|analyst|officer)|compliance\s*(?:analyst|engineer|manager|specialist)|(?:it|cyber|information|security|technology)\s*risk|armis|nozomi|claroty|dragos|ot\s*secur|scada\s*secur|soc\s*2\s*(?:lead|analyst|auditor))\b/i;
var EXCLUDE_COMPANIES_DEFAULT = ['remotejobsone', 'mercor', 'alignerr', 'yo ai labs', 'outlier', 'dataannotation', 'scale ai', 'micro1', 'turing'];
function isSecurityRoleStrict(job, excludeCompanies) {
  job = job || {};
  var co = String(job.company || '').toLowerCase().trim();
  var ex = (excludeCompanies && excludeCompanies.length ? excludeCompanies : EXCLUDE_COMPANIES_DEFAULT).map(function (x) { return String(x).toLowerCase().trim(); }).filter(Boolean);
  for (var i = 0; i < ex.length; i++) { if (co && co.indexOf(ex[i]) >= 0) return false; }
  var t = String(job.title || '').replace(/\bwith\s+security\s+clearance\b/gi, '').replace(/\bsecurity\s+clearance\b/gi, '');
  if (RX_SEC_TITLE.test(t)) return true;
  var d = String(job.description || '').replace(/\bsoc\s*2\b/gi, ' ').replace(/\bsocial\s+security\b/gi, ' ').replace(/\bjob\s+security\b/gi, ' ');
  var n = 0;
  [/\bsiem\b/i, /\bedr\b/i, /\bsecurity\s*operations\s*cent/i, /\bincident\s*response/i, /\bthreat\s*(?:hunt|detect|intel)/i, /\bfirewall/i, /\bids[\s\/]*ips\b/i, /\bmitre\s*att/i,
   /\bcrowdstrike|sentinel(?:one)?|splunk|qradar|palo\s*alto|fortinet|zscaler\b/i, /\bmalware\b/i, /\bphishing\b/i, /\bvulnerability\s*(?:management|assessment|scan)/i, /\bpenetration\s*test/i,
   /\bnist\s*(?:csf|800|rmf)/i, /\bcissp\b/i, /\boscp\b/i, /\bgcih\b/i, /\bconditional\s*access\b/i, /\bzero\s*trust\b/i, /\bdevsecops\b/i].forEach(function (re) { if (re.test(d)) n++; });
  return n >= 4;
}

// #702: contract-to-hire - the client intends to convert the contractor into its own permanent employee.
// That needs local work authorization, so such a posting is never offshoreable (outside India-located postings).
var C2H_RX = /\bcontract[\s-]*to[\s-]*(?:hire|perm(?:anent)?)\b|\btemp(?:orary)?[\s-]*to[\s-]*(?:hire|perm(?:anent)?)\b|\bC2H\b|\bright[\s-]to[\s-]hire\b|\bconver(?:t|ts|sion|ting)\s+(?:in)?to\s+(?:an?\s+)?(?:permanent|full[\s-]?time|FTE|perm)\b|\b(?:permanent|full[\s-]?time|FTE)\s+conversion\b|\bupon\s+permanent\s+conversion\b/i;
function isContractToHire(text) { return C2H_RX.test(String(text || '').replace(/<[^>]+>/g, ' ')); }

// #701: facts a posting states only in its description text - who posted it and the offered rate.
// Text patterns only (no AI). Returns { posterName, posterEmail, rate }, each '' when not stated.
var PF_STOP = /^(team|teams|department|dept|recruitment|recruiting|recruiter|hiring|hr|human|resources|us|information|details|person|name|manager|talent|acquisition|staffing|the|our|your|apply|now|email|phone|via|please|and|or|for|at|to|on|in|click|here|company|confidential|senior|junior|lead|partner|consultant|engineer|analyst|specialist|centers?|security|operations|enterprise|cloud|network|engineering|technology|technologies|services|solutions|support|sales|global|group|inc|llc|ltd|corp|systems|software|digital|cyber|data|it|soc|client|customer|vendor|business|project|program|account|splunk|azure|microsoft|aws|google|cisco|n\/a|na|tbd)$/i;
function extractPostingFacts(description) {
  var out = { posterName: '', posterEmail: '', rate: '' };
  var d = String(description || '').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&');
  if (!d) return out;
  var pm = null, lab = /\b(?:posted\s*by|recruiter(?:\s*name)?|contact(?:\s*person|\s*name)?|point\s*of\s*contact|hiring\s*manager|hiring\s*contact|job\s*poster)\s*[:\-–]\s*/gi, lm;
  while (!pm && (lm = lab.exec(d))) {
    var nm = /^((?:Dr\.?\s|Mr\.?\s|Ms\.?\s|Mrs\.?\s)?[A-Z][A-Za-z.'’-]*(?:[ \t]+[A-Z][A-Za-z.'’-]*){1,3})/.exec(d.slice(lm.index + lm[0].length));
    if (nm) { var w0 = nm[1].replace(/^(?:Dr|Mr|Ms|Mrs)\.?\s/, '').trim().split(/\s+/); var weak = /^(?:contact|point|hiring)/i.test(lm[0]) && !/:\s*$/.test(lm[0]);   // weak labels need a colon
      if (!weak && w0.length >= 2 && !PF_STOP.test(w0[0].replace(/[.']/g, '')) && !PF_STOP.test(w0[1].replace(/[.']/g, ''))) pm = { 0: lm[0] + nm[0], 1: w0.join(' '), index: lm.index }; }
  }
  if (pm) {
    var words = pm[1].trim().split(/\s+/), keep = [];
    for (var i = 0; i < words.length; i++) { if (PF_STOP.test(words[i].replace(/[.']/g, ''))) break; keep.push(words[i]); }
    while (keep.length > 4) keep.pop();
    if (keep.length >= 2 && keep.join(' ').length <= 40) {
      out.posterName = keep.join(' ').replace(/[.,;:\-]+$/, '');
      var mails = d.match(/[\w.+-]+@[\w-]+\.[\w.-]*[a-z]/gi) || [];
      var near = d.slice(pm.index, pm.index + pm[0].length + 200).match(/[\w.+-]+@[\w-]+\.[\w.-]*[a-z]/i);
      var last = keep[keep.length - 1].toLowerCase().replace(/[^a-z]/g, ''), first = keep[0].toLowerCase().replace(/[^a-z]/g, '');
      var byName = mails.filter(function (m) { var l = m.split('@')[0].toLowerCase(); return (last.length > 2 && l.indexOf(last) >= 0) || (first.length > 2 && l.indexOf(first) >= 0); })[0];
      out.posterEmail = byName || (near ? near[0] : '');
    }
  }
  var CUR = '(?:US\\s?\\$|CA\\s?\\$|C\\$|AU\\s?\\$|A\\$|\\$|USD|CAD|AUD|GBP|EUR|\\u00a3|\\u20ac)';
  var NUM = '\\d{2,3}(?:\\.\\d{1,2})?';
  var hr = new RegExp(CUR + '\\s?' + NUM + '(?:\\s?(?:-|\\u2013|to)\\s?' + CUR + '?\\s?' + NUM + ')?\\s?(?:\\/|per|an|a|p\\.?)\\s?(?:hour|hr|h)\\b', 'i').exec(d);
  var day = hr ? null : new RegExp(CUR + '\\s?\\d{3,4}(?:\\s?(?:-|\\u2013|to)\\s?' + CUR + '?\\s?\\d{3,4})?\\s?(?:\\/|per|a|p\\.?)\\s?day\\b', 'i').exec(d);
  var rm = hr || day;
  if (rm) out.rate = rm[0].replace(/\s+/g, ' ').replace(/\s?\/\s?/, '/').trim();
  return out;
}

module.exports = { extractPostingFacts: extractPostingFacts, isContractToHire: isContractToHire, isSecurityRoleStrict: isSecurityRoleStrict, EXCLUDE_COMPANIES_DEFAULT: EXCLUDE_COMPANIES_DEFAULT, isContractPosting: isContractPosting, classifyEngagement: classifyEngagement, classifyEngagementAI: classifyEngagementAI, reverifyOffshoreJob: reverifyOffshoreJob, recheckSavedJob: recheckSavedJob, isVendorClosed: isVendorClosed, aiSetFields: aiSetFields, extractJdLocation: extractJdLocation, isBareLocation: isBareLocation };
