// ============================================================================
// SecVision Match Engine — consultant profile matching for job requirements
//
// Flow:
//   1. matchProfiles (job) → score CACHED profiles first (free), return >=60%
//   2. If not enough matches → topUpProfiles fetches fresh via Apify, caches,
//      scores, merges.
//
// Architecture: source-agnostic. Apify is the current TEST source. Each profile
// is tagged with `source` + `fetchedAt` so production can swap to Dice / own
// funnel and apply per-source retention. Matching engine never cares about source.
//
// Scoring = deterministic HARD GATES (free) + LLM WEIGHTED SCORE (claude-sonnet-4-6).
// ============================================================================

const { getDb } = require('./db');

const APIFY_TOKEN = process.env.APIFY_API_TOKEN;
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
const PROFILE_ACTOR_ID = 'bebity~linkedin-premium-actor';
const SCORING_MODEL = 'claude-sonnet-4-6';
// Bump when the scoring formula changes so cached scores are recomputed rather than
// silently kept. v2 = added the remote-aware location penalty.
const SCORING_VERSION = 3;   // #542 rubric change: unverified certs floor

const TENANT_ID = process.env.ENTRA_TENANT_ID || '';
const CLIENT_ID = process.env.ENTRA_CLIENT_ID || '';

const hdrs = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};

// #689: the proposable-match threshold is configuration, not a constant. 60 is only the default; the live
// value is held in settings {_id:'match_config', threshold} and loaded at the start of every invocation
// (loadMatchConfig). The range starts at 56 because saved scores for cross-country on-site pairs were
// computed with the 0.55 tier (best case 55), so any threshold of 56+ keeps them excluded without re-scoring.
const DEFAULT_MATCH_THRESHOLD = 60;
const MATCH_THRESHOLD_MIN = 56, MATCH_THRESHOLD_MAX = 95;
let MATCH_THRESHOLD = DEFAULT_MATCH_THRESHOLD;
const PAGE_SIZE = 10;                  // profiles shown per page
const FETCH_BATCH = 50;               // profiles pulled from Apify per top-up
const CACHE_COLLECTION = 'consultant_profiles';

// Default scoring weights (tunable later via settings). Must sum to 100.
const DEFAULT_WEIGHTS = {
  skills: 35,
  certifications: 20,
  compliance: 15,
  role: 15,
  experience: 10,
  rate: 5
};

// ---------------------------------------------------------------------------
// JWT auth (mirrors job-db.js)
// ---------------------------------------------------------------------------
function decodeJwt(token) {
  try {
    var parts = token.split('.');
    if (parts.length !== 3) return null;
    var payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    while (payload.length % 4) payload += '=';
    return JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
  } catch (e) { return null; }
}
function validateToken(event) {
  var authHeader = (event.headers || {}).authorization || (event.headers || {}).Authorization || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  var claims = decodeJwt(authHeader.slice(7));
  if (!claims) return null;
  if (claims.iss && TENANT_ID && !claims.iss.includes(TENANT_ID)) return null;
  if (claims.aud && CLIENT_ID && claims.aud !== CLIENT_ID) return null;
  if (claims.exp && claims.exp < Math.floor(Date.now() / 1000)) return null;
  return {
    email: (claims.preferred_username || claims.email || claims.upn || '').toLowerCase(),
    name: claims.name || ''
  };
}

// ---------------------------------------------------------------------------
// ADAPTER: Apify bebity profile → normalized ConsultantProfile
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// #410: Location language normalization
// ---------------------------------------------------------------------------
// LinkedIn returns each profile's location in that profile's own locale, e.g.
//   "Nowy Jork, Stany Zjednoczone"                  (Polish)
//   "Sint-Eloois-Vijve, Région flamande, Belgique"  (French)
//   "Chicago, Illinois, Verenigde Staten"           (Dutch)
//   "Lanham, Maryland, Vereinigte Staaten von Amerika" (German)
//   "Stati Uniti d'America"                          (Italian)
//   "Spojené státy"                                  (Czech)
// We normalize the COUNTRY and common REGION words to English. City names are
// proper nouns and are left alone.
//
// Keys must be lowercase. Longest keys are matched first so "vereinigte staaten von
// amerika" wins over "vereinigte staaten".
const LOCATION_TERM_MAP = {
  // ---- United States (incl. long "of America" forms) ----
  'stany zjednoczone': 'United States',
  'stany zjednoczone ameryki': 'United States',
  'etats-unis': 'United States',
  'états-unis': 'United States',
  "etats-unis d'amerique": 'United States',
  "états-unis d'amérique": 'United States',
  'vereinigte staaten': 'United States',
  'vereinigte staaten von amerika': 'United States',
  'estados unidos': 'United States',
  'estados unidos de américa': 'United States',
  'estados unidos da américa': 'United States',
  'verenigde staten': 'United States',
  'verenigde staten van amerika': 'United States',
  'stati uniti': 'United States',
  "stati uniti d'america": 'United States',
  'spojené státy': 'United States',
  'spojené státy americké': 'United States',
  'spojené štáty': 'United States',
  'amerikas förenta stater': 'United States',
  'amerikai egyesült államok': 'United States',
  'statele unite': 'United States',
  'statele unite ale americii': 'United States',
  'yhdysvallat': 'United States',
  'amerika birleşik devletleri': 'United States',
  'соединённые штаты': 'United States',
  'сполучені штати': 'United States',

  // ---- United Kingdom ----
  'royaume-uni': 'United Kingdom', 'vereinigtes königreich': 'United Kingdom',
  'reino unido': 'United Kingdom', 'regno unito': 'United Kingdom',
  'verenigd koninkrijk': 'United Kingdom', 'wielka brytania': 'United Kingdom',
  'zjednoczone królestwo': 'United Kingdom', 'spojené království': 'United Kingdom',
  'storbritannien': 'United Kingdom', 'birleşik krallık': 'United Kingdom',

  // ---- Other common countries ----
  'belgique': 'Belgium', 'belgië': 'Belgium', 'belgien': 'Belgium', 'belgio': 'Belgium', 'bélgica': 'Belgium',
  'allemagne': 'Germany', 'deutschland': 'Germany', 'duitsland': 'Germany', 'germania': 'Germany',
  'alemania': 'Germany', 'alemanha': 'Germany', 'niemcy': 'Germany', 'německo': 'Germany',
  'frankrijk': 'France', 'frankreich': 'France', 'francia': 'France', 'frança': 'France',
  'francja': 'France', 'francie': 'France',
  'pays-bas': 'Netherlands', 'niederlande': 'Netherlands', 'nederland': 'Netherlands',
  'paesi bassi': 'Netherlands', 'países bajos': 'Netherlands', 'holandia': 'Netherlands',
  'espagne': 'Spain', 'spanien': 'Spain', 'españa': 'Spain', 'spagna': 'Spain',
  'spanje': 'Spain', 'hiszpania': 'Spain', 'espanha': 'Spain',
  'italie': 'Italy', 'italien': 'Italy', 'italia': 'Italy', 'italië': 'Italy', 'włochy': 'Italy',
  'suisse': 'Switzerland', 'schweiz': 'Switzerland', 'svizzera': 'Switzerland',
  'zwitserland': 'Switzerland', 'suiza': 'Switzerland', 'szwajcaria': 'Switzerland',
  'autriche': 'Austria', 'österreich': 'Austria', 'oostenrijk': 'Austria', 'austria': 'Austria',
  'inde': 'India', 'indien': 'India', 'india': 'India', 'indie': 'India',
  'canadá': 'Canada', 'kanada': 'Canada', 'kanadassa': 'Canada',
  'brasil': 'Brazil', 'brésil': 'Brazil', 'brasilien': 'Brazil', 'brasile': 'Brazil',
  'polska': 'Poland', 'pologne': 'Poland', 'polen': 'Poland', 'polonia': 'Poland',
  'irlande': 'Ireland', 'irland': 'Ireland', 'irlanda': 'Ireland', 'ierland': 'Ireland',
  'suède': 'Sweden', 'schweden': 'Sweden', 'sverige': 'Sweden', 'zweden': 'Sweden',
  'danemark': 'Denmark', 'dänemark': 'Denmark', 'danmark': 'Denmark', 'denemarken': 'Denmark',
  'norvège': 'Norway', 'norwegen': 'Norway', 'norge': 'Norway', 'noorwegen': 'Norway',
  'finlande': 'Finland', 'finnland': 'Finland', 'suomi': 'Finland',
  'portugal': 'Portugal', 'portogallo': 'Portugal',
  'tchéquie': 'Czech Republic', 'tschechien': 'Czech Republic', 'česko': 'Czech Republic',
  'česká republika': 'Czech Republic', 'czechy': 'Czech Republic',
  'australie': 'Australia', 'australien': 'Australia', 'australië': 'Australia',
  'singapour': 'Singapore', 'singapur': 'Singapore',
  'émirats arabes unis': 'United Arab Emirates', 'vereinigte arabische emirate': 'United Arab Emirates',
  'emiratos árabes unidos': 'United Arab Emirates',

  // ---- Regions / administrative words ----
  'région flamande': 'Flanders', 'vlaams gewest': 'Flanders', 'flemish region': 'Flanders',
  'région wallonne': 'Wallonia', 'waals gewest': 'Wallonia',
  'région de bruxelles-capitale': 'Brussels', 'brussels hoofdstedelijk gewest': 'Brussels',
  'catalogne': 'Catalonia', 'cataluña': 'Catalonia', 'catalunya': 'Catalonia',
  'baviera': 'Bavaria', 'bayern': 'Bavaria', 'bavière': 'Bavaria',
  'lombardia': 'Lombardy', 'lombardie': 'Lombardy',
  'andalucía': 'Andalusia', 'andalousie': 'Andalusia',

  // ---- Cities that get localized (most city names don't, but a few big ones do) ----
  'nowy jork': 'New York', 'nueva york': 'New York', 'new york city': 'New York',
  'londyn': 'London', 'londres': 'London', 'londra': 'London', 'londen': 'London',
  'parigi': 'Paris', 'parís': 'Paris', 'paryż': 'Paris',
  'rzym': 'Rome', 'roma': 'Rome', 'rom': 'Rome',
  'wiedeń': 'Vienna', 'wien': 'Vienna', 'vienne': 'Vienna', 'vienna': 'Vienna',
  'monachium': 'Munich', 'münchen': 'Munich', 'munich': 'Munich',
  'kolonia': 'Cologne', 'köln': 'Cologne',
  'praga': 'Prague', 'praha': 'Prague', 'prag': 'Prague',
  'warszawa': 'Warsaw', 'warschau': 'Warsaw', 'varsovie': 'Warsaw',
  'bruksela': 'Brussels', 'bruxelles': 'Brussels', 'brussel': 'Brussels', 'brüssel': 'Brussels',
  'genève': 'Geneva', 'genf': 'Geneva', 'ginevra': 'Geneva',
  'zurych': 'Zurich', 'zürich': 'Zurich', 'zurigo': 'Zurich',
  'kopenhaga': 'Copenhagen', 'københavn': 'Copenhagen', 'kopenhagen': 'Copenhagen',
  'lizbona': 'Lisbon', 'lisboa': 'Lisbon', 'lissabon': 'Lisbon', 'lisbonne': 'Lisbon',
  'mediolan': 'Milan', 'milano': 'Milan', 'milan': 'Milan', 'mailand': 'Milan',
  'florencja': 'Florence', 'firenze': 'Florence', 'florenz': 'Florence',
  'wenecja': 'Venice', 'venezia': 'Venice', 'venedig': 'Venice',
  'neapol': 'Naples', 'napoli': 'Naples', 'neapel': 'Naples',
  'turyn': 'Turin', 'torino': 'Turin',
  'sewilla': 'Seville', 'sevilla': 'Seville', 'séville': 'Seville',
  'moskwa': 'Moscow', 'moskau': 'Moscow', 'moscou': 'Moscow', 'mosca': 'Moscow',

  // ---- Cyrillic country names ----
  'канада': 'Canada', 'соединённые штаты': 'United States', 'сполучені штати': 'United States',
  'германия': 'Germany', 'франция': 'France', 'испания': 'Spain', 'австрия': 'Austria',
  'индия': 'India', 'великобритания': 'United Kingdom',
  // ---- Swedish / Nordic country names not already covered ----
  'österrike': 'Austria', 'tyskland': 'Germany', 'frankrike': 'France', 'storbritannien': 'United Kingdom',

  // ---- Administrative prefixes to strip (empty value = drop the prefix, keep the place) ----
  'großraum': '', 'grossraum': '',                       // German "Greater ... area"
  'región metropolitana de': '', 'region metropolitana de': '',
  'área metropolitana de': '', 'area metropolitana di': '',
  'grand': '', 'greater': '',
  'provincia di': '', 'province de': '', 'provincie': '',
  'región de': '', 'region de': '', 'comunidad de': '',
  'comunidad autónoma de': '', 'bundesland': '', 'regione': '',
  'województwo': '', 'kraj': ''
};

// Longest keys first so multi-word terms win over their prefixes.
const LOCATION_TERM_KEYS = Object.keys(LOCATION_TERM_MAP).sort(function (a, b) { return b.length - a.length; });


// #651: LinkedIn sometimes returns its own UI string ("View X's verifications" — in the scraper's locale,
// e.g. Greek "Προβολή επαληθεύσεων του χρήστη X") in place of the headline. Drop it rather than store it.
var LI_JUNK_RE = /verif(?:y|ied|ication|icaciones|ications|iche|ications)|επαληθε|vérification|verifizierung|verificaç|verificatie|verifiering|verifikation|認証|验证|検証|doğrulama|weryfikac/i;
function cleanHeadline(h, name) {
  h = String(h || '').trim();
  if (!h) return '';
  var first = String(name || '').trim().split(/\s+/)[0] || '';
  if (LI_JUNK_RE.test(h) && (!first || h.indexOf(first) >= 0 || /^(view|προβολή|ver|voir|visualizza|anzeigen)/i.test(h))) return '';
  return h.replace(/\s*·\s*\d(?:st|nd|rd|th)\+?\s*$/, '').trim();   // "· 3rd+" degree marker
}
function normalizeLocationToEnglish(loc) {
  if (!loc) return loc;
  var parts = String(loc).split(',').map(function (s) { return s.trim(); }).filter(Boolean);
  var out = parts.map(function (part) {
    var lower = part.toLowerCase();
    // exact match on the whole comma-part
    if (Object.prototype.hasOwnProperty.call(LOCATION_TERM_MAP, lower)) return LOCATION_TERM_MAP[lower];
    // administrative prefix ("Provincia di Milano" -> "Milano" -> "Milan")
    for (var i = 0; i < LOCATION_TERM_KEYS.length; i++) {
      var k = LOCATION_TERM_KEYS[i];
      if (LOCATION_TERM_MAP[k] === '' && lower.indexOf(k + ' ') === 0) {
        var rest = part.slice(k.length).trim();
        var restLower = rest.toLowerCase();
        // the remainder may itself be a translatable place name
        if (Object.prototype.hasOwnProperty.call(LOCATION_TERM_MAP, restLower) && LOCATION_TERM_MAP[restLower]) {
          return LOCATION_TERM_MAP[restLower];
        }
        return rest;
      }
    }
    return part;
  }).filter(function (s) { return s && s.length; });
  // drop consecutive duplicates (e.g. "United States, United States")
  var dedup = out.filter(function (v, i) { return i === 0 || v.toLowerCase() !== out[i - 1].toLowerCase(); });
  return dedup.join(', ');
}

// #459: total experience from a position list. Parses each position's date range,
// merges overlapping intervals (concurrent roles don't double-count), sums the merged
// span with months included; falls back to "N yrs M mos" sums when no dates parse.
// Handles "Jan 2019 - Present", "Jan 2015 - Mar 2020", bare "2015 - 2020", and
// structured {startDate:{year,month},endDate:{...}} entries.
function computeYearsFromExperience(exp) {
  var MONTHS = { jan:0, feb:1, mar:2, apr:3, may:4, jun:5, jul:6, aug:7, sep:8, oct:9, nov:10, dec:11 };
  var intervals = [], fallbackMonths = 0;
  (Array.isArray(exp) ? exp : []).forEach(function (e) {
    // structured dates from some actors: {year,month} objects, ISO strings, or bare numbers
    var sd = e.startDate || e.starts_at || e.start, ed = e.endDate || e.ends_at || e.end;
    function toDate(v, isEnd) {
      if (!v) return isEnd ? new Date() : null;
      if (v.year) return new Date(parseInt(v.year), (v.month ? v.month - 1 : (isEnd ? 11 : 0)), 1);
      if (typeof v === 'number') return new Date(v, isEnd ? 11 : 0, 1);
      if (typeof v === 'string') { var d0 = new Date(v); if (!isNaN(d0.getTime())) return d0; }
      return null;
    }
    if (sd) {
      var start0 = toDate(sd, false), end0 = toDate(ed, true);
      if (start0 && end0 && end0 > start0) { intervals.push([start0.getTime(), end0.getTime()]); return; }
    }
    var txt = (e.duration || '') + ' ' + (e.dateRange || e.dates || '');
    var r = txt.match(/([A-Za-z]{3})[a-z]*\.?\s+(\d{4})\s*[-\u2013\u2014]\s*(?:(Present|Current|Now)|([A-Za-z]{3})[a-z]*\.?\s+(\d{4}))/i);
    if (r && MONTHS[r[1].toLowerCase()] !== undefined) {
      var start = new Date(parseInt(r[2]), MONTHS[r[1].toLowerCase()], 1);
      // LinkedIn counts months INCLUSIVELY (Jan-Mar = 3 mos), so the end month itself counts:
      // use the first day of the FOLLOWING month as the interval end.
      var end = r[3] ? new Date() : (r[4] && MONTHS[r[4].toLowerCase()] !== undefined ? new Date(parseInt(r[5]), MONTHS[r[4].toLowerCase()] + 1, 1) : null);
      if (end && end > start) { intervals.push([start.getTime(), end.getTime()]); return; }
    }
    // numeric ranges: 06/2019 - 03/2021, 06-2019 to 03-2021, 2019/06 variants
    var rn = txt.match(/\b(\d{1,2})[\/\-](\d{4})\s*(?:[-\u2013\u2014]|to)\s*(?:(Present|Current|Now)|(\d{1,2})[\/\-](\d{4}))/i);
    if (rn) {
      var sN = new Date(parseInt(rn[2]), parseInt(rn[1]) - 1, 1);
      var eN = rn[3] ? new Date() : new Date(parseInt(rn[5]), parseInt(rn[4]), 1);
      if (eN > sN) { intervals.push([sN.getTime(), eN.getTime()]); return; }
    }
    // bare year range: "2015 - 2020" / "2019 - Present"
    var ry = txt.match(/\b(19|20)(\d{2})\s*[-\u2013\u2014]\s*(?:(Present|Current|Now)|(19|20)(\d{2}))\b/i);
    if (ry) {
      var ys = parseInt(ry[1] + ry[2], 10);
      var ye = ry[3] ? new Date().getFullYear() : parseInt(ry[4] + ry[5], 10);
      if (ye >= ys) { intervals.push([new Date(ys, 0, 1).getTime(), new Date(ye, 11, 1).getTime()]); return; }
    }
    var ym = txt.match(/(\d+)\s*yrs?/i), mm = txt.match(/(\d+)\s*mos?/i);
    fallbackMonths += (ym ? parseInt(ym[1]) * 12 : 0) + (mm ? parseInt(mm[1]) : 0);
  });
  var totalYears = 0;
  if (intervals.length) {
    intervals.sort(function (a, b) { return a[0] - b[0]; });
    var mergedMs = 0, curS = intervals[0][0], curE = intervals[0][1];
    for (var ii = 1; ii < intervals.length; ii++) {
      if (intervals[ii][0] <= curE) { curE = Math.max(curE, intervals[ii][1]); }
      else { mergedMs += curE - curS; curS = intervals[ii][0]; curE = intervals[ii][1]; }
    }
    mergedMs += curE - curS;
    totalYears = mergedMs / (365.25 * 24 * 3600 * 1000) + fallbackMonths / 12;
  } else {
    totalYears = fallbackMonths / 12;
  }
  return Math.round(totalYears * 10) / 10;   // one decimal keeps the months
}

// Profiles state their own experience ("5+ years of hands-on experience"). When the
// position history is mangled by the scraper (real roles shredded, durations lost),
// the person's stated claim is a better floor than the broken math.
function statedYears(textBlob) {
  var m = (textBlob || '').match(/(\d{1,2})\s*\+?\s*years?(?:\s+of)?\s+(?:hands[- ]on\s+|professional\s+|industry\s+|work(?:ing)?\s+)?experience/i);
  return m ? parseInt(m[1], 10) : 0;
}

function normalizeApifyProfile(p) {
  var exp = Array.isArray(p.experience) ? p.experience : [];
  var totalYears = Math.max(computeYearsFromExperience(exp),
    statedYears((p.summary || '') + ' ' + (p.headline || '')));
  var certs = (Array.isArray(p.certifications) ? p.certifications : [])
    .map(function (c) { return (typeof c === 'string') ? c : (c.name || ''); }).filter(Boolean);
  // Fallback: if actor didn't return a certifications field, scan about/headline/experience text
  // for common cybersecurity cert names so cert-matching still works.
  if (!certs.length) {
    var scanText = ((p.summary || '') + ' ' + (p.headline || '') + ' ' +
      (Array.isArray(p.experience) ? p.experience.map(function (e) { return (e.title || '') + ' ' + (e.description || ''); }).join(' ') : ''));
    var CERT_PATTERNS = ['CISSP', 'CISM', 'CISA', 'CEH', 'OSCP', 'OSCE', 'GCIH', 'GCIA', 'GSEC', 'GPEN', 'GCFA', 'GWAPT',
      'CCSP', 'CCSK', 'Security\\+', 'CompTIA Security', 'CySA\\+', 'PenTest\\+', 'CASP',
      'SC-100', 'SC-200', 'SC-300', 'AZ-500', 'AZ-104', 'AWS Security', 'CCNA', 'CCNP', 'CISSP-ISSAP',
      'CRISC', 'CGEIT', 'CIPP', 'ITIL', 'PMP'];
    CERT_PATTERNS.forEach(function (c) {
      var re = new RegExp('\\b' + c + '\\b', 'i');
      if (re.test(scanText)) certs.push(c.replace('\\+', '+'));
    });
  }
  var currentRole = exp[0] ? (exp[0].title || '') : (p.headline || '');
  var currentCompany = exp[0] ? (exp[0].companyName || '') : '';

  return {
    // identity
    source: 'apify-linkedin',
    sourceId: p.vanityName || p.urn || p.linkedinUrl || '',
    linkedinUrl: p.linkedinUrl || '',
    name: ((p.firstName || '') + ' ' + (p.lastName || '')).trim() || p.vanityName || 'Unknown',
    headline: cleanHeadline(p.headline, ((p.firstName || '') + ' ' + (p.lastName || ''))),
    location: normalizeLocationToEnglish(p.location || ''),
    industry: p.industry || '',
    profilePicture: p.profilePictureUrl || '',
    // scored attributes
    skills: Array.isArray(p.skills) ? p.skills : [],
    certifications: certs,
    currentRole: currentRole,
    currentCompany: currentCompany,
    yearsExperience: totalYears,
    experience: exp.map(function (e) {
      return {
        title: e.title || '', company: e.companyName || '',
        duration: e.duration || '', description: e.description || '',
        location: e.location || ''
      };
    }),
    summary: p.summary || '',
    education: Array.isArray(p.education) ? p.education.map(function (ed) {
      return { school: ed.schoolName || '', degree: ed.degreeName || '', field: ed.fieldOfStudy || '' };
    }) : [],
    languages: Array.isArray(p.languages) ? p.languages.map(function (l) { return l.name; }) : [],
    // Contractor detection: employmentType in experience, or freelance/consultant/contractor signals
    contractorSignal: (function () {
      var txt = ((p.headline || '') + ' ' + (p.summary || '') + ' ' +
        exp.map(function (e) { return (e.title || '') + ' ' + (e.employmentType || '') + ' ' + (e.companyName || ''); }).join(' ')).toLowerCase();
      var isContractor = /\b(freelanc|contract|consultant|self-employed|independent|c2c|corp-to-corp|1099|sole proprietor|contractor)\b/.test(txt);
      var hasContractEmployment = exp.some(function (e) { return /freelance|contract|self-employed/i.test(e.employmentType || ''); });
      return { likely: isContractor || hasContractEmployment, employmentTypes: exp.map(function (e) { return e.employmentType || ''; }).filter(Boolean) };
    })(),
    // hard-gate attributes — LinkedIn rarely exposes these, so default unknown
    workAuthorization: 'unknown',
    securityClearance: 'unknown',
    availability: 'unknown',
    rateExpectation: null,
    fetchedAt: new Date()
  };
}

// ---------------------------------------------------------------------------
// Extract structured REQUIREMENTS from a job record
// ---------------------------------------------------------------------------
function extractJobRequirements(job) {
  function toArr(v) {
    if (!v) return [];
    if (Array.isArray(v)) return v.filter(Boolean);
    return String(v).split(/[,;|]/).map(function (s) { return s.trim(); }).filter(Boolean);
  }
  return {
    jobId: job._id ? String(job._id) : (job.jobId || ''),
    title: job.title || job.titleClean || '',
    role: job.titleClean || job.title || '',
    tools: toArr(job.tools),
    certifications: toArr(job.certifications),
    compliance: toArr(job.compliance),
    experienceRequired: job.experience || '',
    country: job.detectedCountry || job.searchCountry || '',
    location: job.location || '',
    isContractRole: (job.jobType === 'Contract') || /\bcontract\b|c2c|corp-to-corp|contractor|freelance/i.test(job.jobType || ''),
    remote: (job.remote || '') + ' ' + (job.workType || ''),   // #534: manual/scraped jobs carry the mode in workType
    jobType: job.jobType || '',
    salary: job.salary || '',
    margin: job.margin || '',
    offshoreOk: job.offshoreOk || '',   // #634: classifier verdict — 'yes' switches the country penalty off
    workMode: job.workMode || '',       // #636: AI verdict remote/hybrid/onsite — authoritative in jobIsRemote
    reqHash: (function () {   // #583 D-C: fingerprint of the scoring-relevant requirement
      var basis = [job.title, job.skills, job.tools, job.certifications, job.compliance, job.experience, job.salary, job.margin, job.remote, job.workType, job.jobType, job.detectedCountry, job.location, job.offshoreOk, job.workMode].map(function (x) { return String(x || '').toLowerCase().trim(); }).join('|');
      var h = 0; for (var i = 0; i < basis.length; i++) h = ((h << 5) - h + basis.charCodeAt(i)) | 0;
      return 'rq_' + Math.abs(h).toString(36);
    })(),
    // hard-gate requirements (parsed from description where possible)
    requiresClearance: /clearance|cleared|ts\/sci|secret|public trust/i.test(job.description || job.eligibility || ''),
    requiresCitizen: /u\.?s\.?\s*citizen|must be a citizen|citizenship required/i.test(job.description || job.eligibility || ''),
    onsite: /on-?site|in-?person|hybrid/i.test((job.remote || '') + ' ' + (job.location || '')),
    // Education requirement — only score education when the JD actually mentions a degree requirement
    educationRequired: (function () {
      var d = (job.description || '') + ' ' + (job.eligibility || '');
      var m = d.match(/\b(bachelor'?s?|master'?s?|ph\.?d|doctorate|b\.?s\.?|m\.?s\.?|b\.?tech|m\.?tech|degree)\b[^.]{0,60}/i);
      return m ? m[0].trim().slice(0, 80) : '';
    })(),
    description: (job.description || '').slice(0, 1500)
  };
}

// ---------------------------------------------------------------------------
// HARD GATES (deterministic, no LLM). Returns {passed, reasons[], flags[]}
// "unknown" → flagged caution, not auto-fail (recruiter verifies).
// ---------------------------------------------------------------------------
function applyHardGates(req, profile) {
  var reasons = [];   // hard failures
  var flags = [];     // unknowns to verify manually

  // Clearance
  if (req.requiresClearance) {
    var _sc = profile.securityClearance || 'unknown';
    if (_sc === 'unknown') flags.push('Clearance required — not stated on profile, verify');
    else if (!/secret|ts|clearance|public trust/i.test(_sc)) reasons.push('Lacks required security clearance');
  }
  // Citizenship / work authorization
  if (req.requiresCitizen) {
    var _wa = profile.workAuthorization || 'unknown';
    if (_wa === 'unknown') flags.push('US citizenship required — not stated, verify');
    else if (!/citizen|gc|green card/i.test(_wa)) reasons.push('Does not meet citizenship requirement');
  }
  // Availability (only a flag, never a hard fail for now)
  if (profile.availability === 'unknown') flags.push('Availability not stated, confirm');
  // #685: consultant-side work-mode constraint (e.g. "remote only until Dec 2027") — a dated hard gate for on-site /
  // hybrid roles; expires automatically after the date. Unknown job work mode is a flag, not a fail.
  var wmp = String(profile.workModePref || 'any').toLowerCase();
  if (wmp === 'remote-only') {
    var until = profile.workModePrefUntil ? new Date(profile.workModePrefUntil) : null;
    var active = !until || isNaN(until.getTime()) || until.getTime() > Date.now();
    if (active) {
      var jr = jobIsRemote(req), jwm = String(req.workMode || '').toLowerCase();
      var untilTxt = until && !isNaN(until.getTime()) ? ' until ' + until.toISOString().slice(0, 10) : '';
      if (jr === false || jwm === 'hybrid' || jwm === 'onsite') reasons.push('Consultant is remote-only' + untilTxt + '; role is ' + (jwm || 'on-site/hybrid'));
      else if (jr !== true) flags.push('Consultant is remote-only' + untilTxt + ' — confirm the role is remote');
    }
  }

  return { passed: reasons.length === 0, reasons: reasons, flags: flags };
}

// ---------------------------------------------------------------------------
// LLM BATCH SCORING — score N profiles against one job in a single call
// ---------------------------------------------------------------------------
// #574/#575: the rate offered to the CONSULTANT is the client budget minus SecVision's margin
// (margin defaults to 25% when the job doesn't specify one). Handles "$40/hr", "$35-45/hr",
// percentage margins ("25%") and absolute margins in the same unit ("$10/hr").
function effectiveBudget(salary, margin) {
  var sRaw = String(salary || '').trim();
  if (!sRaw || /not disclosed|see details|^tbd|^n\/?a$/i.test(sRaw)) return 'not specified';
  var nums = sRaw.match(/\d+(?:\.\d+)?/g);
  if (!nums) return 'not specified';
  var mRaw = String(margin || '').trim();
  var pct = null, abs = null;
  if (!mRaw) pct = 25;                                   // default margin
  else if (/%/.test(mRaw)) pct = parseFloat(mRaw) || 25;
  else { var mn = mRaw.match(/\d+(?:\.\d+)?/); abs = mn ? parseFloat(mn[0]) : null; if (abs == null) pct = 25; }
  var eff = nums.slice(0, 2).map(function (x) {
    var v = parseFloat(x);
    var e = (pct != null) ? v * (1 - pct / 100) : Math.max(0, v - abs);
    return Math.round(e * 100) / 100;
  });
  var cur = (sRaw.match(/[$\u20b9\u20ac\u00a3]|USD|INR|EUR/i) || ['$'])[0];
  var unit = (sRaw.match(/\/\s*(hr|hour|day|week|month|mo|annum|year|yr)/i) || [,'hr'])[1];
  var span = eff.length > 1 ? eff[0] + '-' + eff[1] : String(eff[0]);
  return cur + span + '/' + unit + ' (client budget ' + sRaw + ' less SecVision margin ' + (pct != null ? pct + '%' : cur + abs + '/' + unit) + ')';
}
// #581 D-D: SecVision-verified screenings relevant to this job, still within 12-month validity
function relevantScreenings(req, p) {
  var arr = Array.isArray(p.screenings) ? p.screenings : [];
  if (!arr.length) return [];
  var cutoff = Date.now() - 365 * 24 * 3600 * 1000;
  var jobTerms = ((req.skills || []).concat(req.certifications || [], [req.title || '']).join(' ') + ' ' + String(req.tools || '')).toLowerCase();
  return arr.filter(function (sc) {
    var d = new Date(sc.date || 0).getTime();
    if (!(d > cutoff)) return false;
    var area = String(sc.skillArea || '').toLowerCase();
    var toks = area.split(/[^a-z0-9]+/).filter(function (t) { return t.length > 2; });
    return toks.some(function (t) { return jobTerms.indexOf(t) >= 0; });
  }).map(function (sc) { return { skillArea: sc.skillArea, pct: sc.pct, date: String(sc.date || '').slice(0, 10) }; });
}
// #725: read the scoring answer even when it is not clean JSON. Returns an array of score objects (possibly
// fewer than asked). Order of attempts: plain JSON, the array inside surrounding prose, a cut-off array, and
// finally object by object - so one broken object (usually a stray quote in "reason") no longer loses the rest.
function parseScoreArray(text) {
  text = String(text || '').replace(/```json|```/g, '').trim();
  var ok = function (a) { return Array.isArray(a) ? a.filter(function (x) { return x && typeof x === 'object'; }) : null; };
  try { var a1 = ok(JSON.parse(text)); if (a1) return a1; } catch (e) {}
  var jm = text.match(/\[[\s\S]*\]/);
  if (jm) { try { var a2 = ok(JSON.parse(jm[0])); if (a2) return a2; } catch (e2) {} }
  var lb = text.indexOf('['), le = text.lastIndexOf('}');
  if (lb >= 0 && le > lb) { try { var a3 = ok(JSON.parse(text.slice(lb, le + 1) + ']')); if (a3) return a3; } catch (e3) {} }
  var out = [], objs = text.match(/\{[^{}]*\}/g) || [];
  objs.forEach(function (o) {
    try { var j = JSON.parse(o); if (j && typeof j === 'object' && j.i !== undefined) { out.push(j); return; } } catch (e4) {}
    var num = function (k) { var m = new RegExp('"' + k + '"\\s*:\\s*"?(-?\\d+(?:\\.\\d+)?)').exec(o); return m ? Number(m[1]) : undefined; };
    var i = num('i'); if (i === undefined || num('skills') === undefined) return;
    var rm = /"reason"\s*:\s*"([\s\S]*?)"\s*\}?\s*$/.exec(o);
    out.push({ i: i, skills: num('skills'), certifications: num('certifications'), compliance: num('compliance'), role: num('role'), experience: num('experience'), rate: num('rate'), education: num('education'), reason: rm ? rm[1].replace(/\\?"/g, "'").slice(0, 120) : '' });
  });
  return out;
}
// #725: one scoring call, then up to two more for the profiles it did not return a score for, as long as
// the request's time allows. Resolves with the profiles that were scored; the rest are simply absent, and
// the caller leaves them for a later pass. Rejects only when nothing at all could be scored.
async function scoreProfilesBatch(req, profiles, weights) {
  var t0 = Date.now(), done = [], left = profiles.slice(), lastErr = null;
  for (var attempt = 0; attempt < 3 && left.length; attempt++) {
    var remain = 23000 - (Date.now() - t0);
    if (attempt > 0 && remain < 9000) break;            // not enough time for another call inside this request
    try {
      var got = await scoreProfilesOnce(req, left, weights, Math.min(22000, remain));
      done = done.concat(got);
      var have = {}; got.forEach(function (g) { have[String(g.profile.sourceId)] = 1; });
      left = left.filter(function (p) { return !have[String(p.sourceId)]; });
      lastErr = null;
    } catch (e) {
      lastErr = e;
      if (!/unparseable|timed out|overloaded|rate.?limit|529|500|502|503|504|request failed/i.test(String(e && e.message))) break;   // not worth retrying (billing, key, model)
    }
  }
  if (!done.length && lastErr) throw lastErr;
  return done;
}
async function scoreProfilesOnce(req, profiles, weights, timeoutMs) {
  if (!profiles.length) return [];
  if (!ANTHROPIC_API_KEY) throw new Error('ANTHROPIC_API_KEY not configured');

  // Compact each profile so the prompt stays lean
  var compact = profiles.map(function (p, i) {
    return {
      i: i,
      role: p.currentRole || p.headline,
      years: p.yearsExperience,
      contractor: p.contractorSignal ? p.contractorSignal.likely : false,
      rate: p.rateExpectation || p.hourlyRate || '',   // #570: the scorer must SEE the candidate's rate
      verifiedScreenings: relevantScreenings(req, p),   // #581: SecVision-tested evidence for this job's skill area
      skills: (p.skills || []).slice(0, 25),
      certs: (p.certifications || []).slice(0, 12),
      summary: (p.summary || '').slice(0, 200),
      exp: (p.experience || []).slice(0, 3).map(function (e) {
        return (e.title || '') + ' @ ' + (e.company || '') + (e.description ? ': ' + e.description.slice(0, 80) : '');
      })
    };
  });

  var sys = 'You are an expert cybersecurity staffing matcher. Score each candidate against the job on a 0-100 scale for each dimension. ' +
    'Use semantic understanding: e.g. "Splunk ES + QRadar" satisfies a "SIEM engineering" requirement even without exact keywords. ' +
    'Be strict and realistic. Return ONLY valid JSON, no prose, no markdown fences.';

  // Education is scored ONLY when the JD requires it; otherwise it's ignored (no penalty).
  var scoreEducation = !!req.educationRequired;
  var w = Object.assign({}, weights);
  if (scoreEducation) {
    // carve out 10 points for education, proportionally from the others
    var edW = 10;
    var factor = (100 - edW) / 100;
    w = { skills: Math.round(weights.skills * factor), certifications: Math.round(weights.certifications * factor),
      compliance: Math.round(weights.compliance * factor), role: Math.round(weights.role * factor),
      experience: Math.round(weights.experience * factor), rate: Math.round(weights.rate * factor), education: edW };
  }

  var prompt =
    'JOB REQUIREMENTS:\n' +
    'Role: ' + req.role + '\n' +
    'Tools/Technologies required: ' + (req.tools.join(', ') || 'not specified') + '\n' +
    'Certifications preferred: ' + (req.certifications.join(', ') || 'none') + '\n' +
    'Compliance experience: ' + (req.compliance.join(', ') || 'none') + '\n' +
    'Experience required: ' + (req.experienceRequired || 'not specified') + '\n' +
    'Rate/Budget available for the consultant: ' + effectiveBudget(req.salary, req.margin) + '\n' +
    'VERIFIED SCREENING RULE: if a candidate carries verifiedScreenings (SecVision-administered tests within the last 12 months for this job\'s skill area), treat that as PROVEN evidence: the skills AND certifications dimensions must each be at least the screening percentage (capped at 90), regardless of how thin the self-written profile is; append \"verified by SecVision screening <pct>%\" to the reason. A verified screening never lowers a dimension.\n' +
    'RATE SCORING RULE: score the rate dimension ONLY by comparing the candidate rate against the AVAILABLE-for-consultant rate above (already net of margin). Candidate rate EQUAL TO OR BELOW that available rate = exactly 100 (affordability is binary - a lower rate is not \"better\"); if the candidate rate is below HALF the available rate, still score 100 but append \"rate well below market - verify seniority\" to the reason; slightly above the available rate = 55-70; far above = 10-40. If EITHER the budget or the candidate rate is missing, score rate exactly 50 (neutral unknown) - never guess or assume an average.\n' +
    (scoreEducation ? 'Education required: ' + req.educationRequired + '\n' : '') +
    'NOTE: geography/location/time zone is scored by a separate deterministic system — do NOT consider candidate location in ANY dimension.\n' +
    'Engagement type: ' + (req.isContractRole ? 'CONTRACT — prefer candidates who are contractors/consultants/freelancers open to contract work (see contractorLikely flag). Penalize role score for candidates who appear to be settled full-time employees not open to contract.' : 'Full-time or either') + '\n\n' +
    'CANDIDATES (JSON array):\n' + JSON.stringify(compact) + '\n\n' +
    'UNKNOWN vs ABSENT: if a candidate lists NO certifications, score certifications 45 (unverified — not zero) and add "certs unverified" to the reason; same for compliance (score 45 when none listed). Only score these low when the profile suggests the candidate genuinely lacks them despite a detailed profile.' + String.fromCharCode(10) +
    'For EACH candidate return an object with these 0-100 scores:\n' +
    '  skills, certifications, compliance, role, experience, rate' + (scoreEducation ? ', education' : '') + '\n' +
    '(rate: 50 if unknown. For CONTRACT roles, factor contractor-availability into "role".' +
    (scoreEducation ? ' Score "education" 0-100 vs required education.' : '') + ') Add a SHORT "reason" (max 8 words).\n' +
    'Respond with ONLY a JSON array, no other text:\n' +
    '[{"i":0,"skills":85,"certifications":70,"compliance":60,"role":90,"experience":80,"rate":50' + (scoreEducation ? ',"education":75' : '') + ',"reason":"..."}]';

  var ctrl = new AbortController();
  var tmo = setTimeout(function () { ctrl.abort(); }, Math.max(4000, timeoutMs || 22000));  // hard cap just under Netlify's 26s
  var resp, data;
  try {
    resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: SCORING_MODEL,
        max_tokens: 3000,
        system: sys,
        messages: [{ role: 'user', content: prompt }]
      }),
      signal: ctrl.signal
    });
    data = await resp.json();
  } catch (e) {
    clearTimeout(tmo);
    throw new Error(e.name === 'AbortError' ? 'Scoring timed out — try again (fewer profiles will score per pass)' : 'Scoring request failed: ' + e.message);
  }
  clearTimeout(tmo);
  if (data.error) throw new Error('Anthropic: ' + (data.error.message || JSON.stringify(data.error)));

  var text = (data.content || []).filter(function (c) { return c.type === 'text'; }).map(function (c) { return c.text; }).join('');
  var scores = parseScoreArray(text);
  if (!scores.length) throw new Error('LLM returned unparseable JSON: ' + text.slice(0, 160));

  // Merge scores back onto profiles + compute weighted overall
  return profiles.map(function (p, idx) {
    var s = scores.find(function (x) { return Number(x.i) === idx; });
    if (!s || s.skills === undefined || s.role === undefined) return null;   // #725: no score came back for this profile - leave it for a retry
    var dims = {
      skills: clamp(s.skills), certifications: clamp(s.certifications), compliance: clamp(s.compliance),
      role: clamp(s.role), experience: clamp(s.experience), rate: clamp(s.rate === undefined ? 50 : s.rate)
    };
    if (scoreEducation) dims.education = clamp(s.education === undefined ? 50 : s.education);
    var base = Math.round(
      (dims.skills * w.skills + dims.certifications * w.certifications +
        dims.compliance * w.compliance + dims.role * w.role +
        dims.experience * w.experience + dims.rate * w.rate +
        (scoreEducation ? dims.education * w.education : 0)) / 100
    );
    // Soft location penalty — severity depends on whether the role is remote.
    var lf = locationFit(req, p);
    var overall = Math.round(base * lf.factor);
    dims.location = lf.sameCountry === null ? 50 : (lf.sameCountry ? 100 : Math.round(lf.factor * 100));
    var reason = s.reason || '';
    if (lf.note) reason = reason ? (reason + ' · ' + lf.note) : lf.note;
    return {
      profile: p, overall: overall, dimensions: dims, reason: reason,
      locationFit: { sameCountry: lf.sameCountry, factor: lf.factor, profileCountry: lf.profCountry, baseScore: base }
    };
  }).filter(Boolean);
}
function clamp(n) { n = parseInt(n); if (isNaN(n)) return 0; return Math.max(0, Math.min(100, n)); }

// ---------------------------------------------------------------------------
// Stage 3: reverse matching — score a batch of JOBS against one CONSULTANT.
// ---------------------------------------------------------------------------
// Forward matching scores many candidates against one job. This is the inverse:
// given one consultant, score how well each job fits them. Reuses the same weighted
// dimensions and the same deterministic location penalty for consistency.
async function scoreJobsForConsultant(consultant, jobs, weights) {
  if (!jobs.length) return [];
  if (!ANTHROPIC_API_KEY) throw new Error('ANTHROPIC_API_KEY not configured');

  var w = weights || DEFAULT_WEIGHTS;
  var compact = jobs.map(function (j, i) {
    return {
      i: i,
      title: j.title || j.titleClean || '',
      company: j.company || '',
      skills: (j.skills && j.skills !== 'See details') ? String(j.skills).slice(0, 400) : '',
      certifications: (j.certifications && j.certifications !== 'See details') ? String(j.certifications).slice(0, 200) : '',
      compliance: (j.compliance && j.compliance !== 'See details') ? String(j.compliance).slice(0, 200) : '',
      tools: (j.tools && j.tools !== 'See details') ? String(j.tools).slice(0, 200) : '',
      experience: j.experience || j.experienceLevel || ''
    };
  });

  var cSkills = (consultant.skills || []).join(', ');
  var cCerts = (consultant.certifications || []).join(', ');
  var prompt =
    'You are matching ONE cybersecurity consultant against several job openings. '
    + 'Score how well the CONSULTANT fits EACH job.\n\n'
    + 'CONSULTANT:\n'
    + '  Role: ' + (consultant.currentRole || consultant.headline || '') + '\n'
    + '  Experience: ' + (consultant.yearsExperience || 'unknown') + ' years\n'
    + '  Skills: ' + (cSkills || 'not listed') + '\n'
    + '  Certifications: ' + (cCerts || 'none listed') + '\n'
    + '  Summary: ' + String(consultant.summary || '').slice(0, 500) + '\n\n'
    + 'JOBS (JSON array):\n' + JSON.stringify(compact) + '\n\n'
    + 'For EACH job return 0-100 scores for how well THIS consultant fits THAT job: '
    + 'skills, certifications, compliance, role, experience, rate (50 if unknown). '
    + 'Also a short "reason" (max 18 words).\n'
    + 'Respond with ONLY a JSON array: [{"i":0,"skills":..,"certifications":..,"compliance":..,'
    + '"role":..,"experience":..,"rate":..,"reason":".."}, ...]. No prose, no code fences.';

  var ctrl = new AbortController();
  var tmo = setTimeout(function () { ctrl.abort(); }, 22000);
  var scores;
  try {
    var resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST', signal: ctrl.signal,
      headers: { 'Content-Type': 'application/json', 'x-api-key': ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({ model: SCORING_MODEL, max_tokens: 1200, messages: [{ role: 'user', content: prompt }] })   // #664b: same Sonnet model as the job side; batch of 4 keeps the reply inside the 22 s window
    });
    if (!resp.ok) throw new Error('Anthropic ' + resp.status);
    var data = await resp.json();
    var txt = (data.content || []).filter(function (b) { return b.type === 'text'; }).map(function (b) { return b.text; }).join('').trim();
    txt = txt.replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/, '').trim();
    try { scores = JSON.parse(txt); }
    catch (pe) {
      // #660: salvage complete objects from a truncated / slightly malformed array instead of failing the whole batch
      scores = [];
      var re = /\{[^{}]*"i"\s*:\s*(\d+)[^{}]*\}/g, m;
      while ((m = re.exec(txt))) { try { scores.push(JSON.parse(m[0])); } catch (e2) {} }
      if (!scores.length) throw new Error('Scoring response could not be parsed (' + txt.slice(0, 80) + ')');
    }
  } finally { clearTimeout(tmo); }

  // #660: jobs the model did not return are left unscored (not cached) so they are retried next time
  var kept = jobs.map(function (j, i) { return { j: j, i: i }; }).filter(function (p) { return (scores || []).some(function (x) { return x.i === p.i; }); });
  return kept.map(function (p) {
    var j = p.j, i = p.i;
    var s = (scores || []).find(function (x) { return x.i === i; }) || {};
    var dims = {
      skills: clamp(s.skills), certifications: clamp(s.certifications),
      compliance: clamp(s.compliance), role: clamp(s.role),
      experience: clamp(s.experience), rate: clamp(s.rate === undefined ? 50 : s.rate)
    };
    var base = Math.round(
      (dims.skills * w.skills + dims.certifications * w.certifications +
        dims.compliance * w.compliance + dims.role * w.role +
        dims.experience * w.experience + dims.rate * w.rate) / 100
    );
    var req = { country: j.detectedCountry || '', location: j.location || '', jobType: j.jobType || '', title: j.title || '', remote: (j.remote || '') + ' ' + (j.workType || '') };
    var lf = locationFit(req, consultant);
    var overall = Math.round(base * lf.factor);
    return {
      job: j, overall: overall, dimensions: dims, reason: s.reason || '',
      locationFit: { sameCountry: lf.sameCountry, factor: lf.factor, jobCountry: canonCountry(j.detectedCountry || ''), baseScore: base }
    };
  });
}


// ---------------------------------------------------------------------------
// Location fit — deterministic, applied AFTER the LLM's weighted score.
// ---------------------------------------------------------------------------
// Geography is a factual comparison, so we don't ask the LLM to judge it (it would
// cost tokens and be less reliable). Instead the LLM scores skills/certs/etc., and
// we multiply that by a location factor.
//
// Severity depends on the job's work arrangement:
//   * ON-SITE / HYBRID  -> an out-of-country consultant realistically can't be placed
//                          (work auth, payroll, on-site expectation) => heavy penalty.
//   * REMOTE            -> out-of-country is workable => light penalty, so in-country
//                          still ranks first but others remain visible.
// #671: the on-site cross-country tier is the IMPLICIT EXCLUSION of the patent spec (FIG. 2, 230/235):
// the weighted sum is normalised to 1, so a pair's best score is the tier value, and a tier below
// MATCH_THRESHOLD can never be proposed. That only holds while tier < threshold, so the tier is
// derived from the threshold (never above threshold - 5 points) instead of being an independent
// constant — lowering MATCH_THRESHOLD can no longer silently re-admit cross-country on-site pairs.
const LOC_PENALTY = {
  onsite:  { sameCountry: 1.00, otherCountry: 0.55 },              // heavy: below threshold => excluded by arithmetic (set by applyMatchThreshold)
  remote:  { sameCountry: 1.00, otherCountry: 0.90 },              // light: ~10% cut
  unknown: { sameCountry: 1.00, otherCountry: 0.75 }               // middle ground
};
// #689: one place sets the threshold AND the tier derived from it, and asserts the #671 invariant each time.
function applyMatchThreshold(t) {
  t = Math.round(Number(t));
  if (!isFinite(t)) t = DEFAULT_MATCH_THRESHOLD;
  t = Math.min(MATCH_THRESHOLD_MAX, Math.max(MATCH_THRESHOLD_MIN, t));
  var tier = Math.min(0.55, (t - 5) / 100);
  if (!(tier * 100 < t)) throw new Error('#671 invariant: on-site cross-country location tier must stay below MATCH_THRESHOLD');
  MATCH_THRESHOLD = t;
  LOC_PENALTY.onsite.otherCountry = tier;
  hdrs['X-Match-Threshold'] = String(t);   // the UI reads this header so its labels and colours follow the setting
  return t;
}
applyMatchThreshold(DEFAULT_MATCH_THRESHOLD);
var _matchCfgAt = 0;
async function loadMatchConfig(db, force) {
  if (!force && Date.now() - _matchCfgAt < 30000) return MATCH_THRESHOLD;   // warm instance: re-read at most every 30 s
  try {
    var mcDoc = await db.collection('settings').findOne({ _id: 'match_config' });
    applyMatchThreshold(mcDoc && mcDoc.threshold != null ? mcDoc.threshold : DEFAULT_MATCH_THRESHOLD);
    _matchCfgAt = Date.now();
  } catch (e) { /* settings unreadable: keep the value already in force */ }
  return MATCH_THRESHOLD;
}

function jobIsRemote(req) {
  // #572: the remote field itself is authoritative when it carries an explicit value —
  // "Yes"/"true" (the popup edit stores "Yes") means remote even though the WORD isn't there.
  var wm = String(req.workMode || '').toLowerCase();   // #636
  if (wm === 'remote') return true;
  if (wm === 'hybrid' || wm === 'onsite') return false;
  var rf = String(req.remote || '').trim().toLowerCase();
  if (/^(yes|true|remote)\b/.test(rf)) return true;
  if (/^(no|false)\b/.test(rf) && !/hybrid|remote/.test(rf)) return false;
  var hay = (rf + ' ' + (req.jobType || '') + ' ' + (req.title || '') + ' ' + (req.location || '')).toLowerCase();
  if (/\b(remote|work from home|wfh|telecommute|anywhere|distributed)\b/.test(hay)) return true;
  if (/\b(on-?site|onsite|in-?office|hybrid)\b/.test(hay)) return false;
  return null; // unknown
}

// Normalize a country string for comparison ("USA"/"United States"/"US" -> "united states")
// #428: LinkedIn returns countries in many languages/scripts. For matching to work, a
// consultant in "Kanada"/"Канада" and a job in "Canada" must resolve to the SAME country.
// This maps localized/native country names (lowercased) to canonical English.
const COUNTRY_ALIASES = {
  'canada': 'canada', 'kanada': 'canada', 'канада': 'canada', 'canadá': 'canada', 'ca': 'canada',
  'united states': 'united states', 'usa': 'united states', 'us': 'united states',
  'vereinigte staaten': 'united states', 'estados unidos': 'united states', 'états-unis': 'united states',
  'stany zjednoczone': 'united states', 'verenigde staten': 'united states', 'stati uniti': 'united states',
  'соединённые штаты': 'united states', 'сполучені штати': 'united states',
  'united kingdom': 'united kingdom', 'uk': 'united kingdom', 'großbritannien': 'united kingdom',
  'grossbritannien': 'united kingdom', 'royaume-uni': 'united kingdom', 'reino unido': 'united kingdom',
  'vereinigtes königreich': 'united kingdom', 'storbritannien': 'united kingdom',
  'germany': 'germany', 'deutschland': 'germany', 'allemagne': 'germany', 'alemania': 'germany',
  'tyskland': 'germany', 'niemcy': 'germany', 'германия': 'germany',
  'austria': 'austria', 'österreich': 'austria', 'osterreich': 'austria', 'österrike': 'austria',
  'autriche': 'austria', 'австрия': 'austria',
  'switzerland': 'switzerland', 'schweiz': 'switzerland', 'suisse': 'switzerland', 'svizzera': 'switzerland',
  'france': 'france', 'frankreich': 'france', 'frankrike': 'france', 'франция': 'france',
  'netherlands': 'netherlands', 'niederlande': 'netherlands', 'nederland': 'netherlands', 'pays-bas': 'netherlands',
  'belgium': 'belgium', 'belgique': 'belgium', 'belgië': 'belgium', 'belgien': 'belgium',
  'spain': 'spain', 'españa': 'spain', 'espagne': 'spain', 'spanien': 'spain', 'испания': 'spain',
  'italy': 'italy', 'italia': 'italy', 'italien': 'italy', 'italie': 'italy',
  'ireland': 'ireland', 'irland': 'ireland', 'irlande': 'ireland',
  'india': 'india', 'indien': 'india', 'inde': 'india', 'индия': 'india',
  'australia': 'australia', 'australien': 'australia', 'australie': 'australia',
  'sweden': 'sweden', 'sverige': 'sweden', 'schweden': 'sweden',
  'poland': 'poland', 'polska': 'poland', 'polen': 'poland', 'pologne': 'poland',
  'brazil': 'brazil', 'brasil': 'brazil', 'brasilien': 'brazil',
  'singapore': 'singapore', 'singapur': 'singapore',
  'united arab emirates': 'united arab emirates', 'uae': 'united arab emirates',
  'vereinigte arabische emirate': 'united arab emirates'
};
// Profiles often carry a bare city ("Greater Bengaluru Area") with no country. The harvest
// country-gate uses these hints as a fallback so such profiles aren't wrongly rejected.
// LinkedIn geoUrn IDs: the bebity actor's location autocomplete fails on plain country names
// ("Couldn't look up location \"India\""), but its docs accept raw geo IDs, which skip the
// broken lookup entirely. These are LinkedIn's stable country geoUrn values.
const COUNTRY_GEO_IDS = {   // #659: LinkedIn geoUrn IDs — the actor's own place-name lookup fails for bare country names
  'india': '102713980', 'united states': '103644278', 'united kingdom': '101165590', 'canada': '101174742',
  'australia': '101452733', 'new zealand': '105490917', 'ireland': '104738515', 'germany': '101282230', 'france': '105015875',
  'netherlands': '102890719', 'belgium': '100565514', 'switzerland': '106693272', 'sweden': '105117694', 'denmark': '104514075',
  'norway': '103819153', 'spain': '105646813', 'italy': '103350119', 'poland': '105072130', 'singapore': '102454443',
  'united arab emirates': '104305776', 'saudi arabia': '100459316', 'qatar': '104170880', 'south africa': '104035573',
  'japan': '101355337', 'malaysia': '106808692', 'philippines': '103121230', 'mexico': '103323778', 'brazil': '106057199'
};
const COUNTRY_CITY_HINTS = {
  'india': /\b(bengaluru|bangalore|mumbai|pune|hyderabad|chennai|new delhi|delhi|noida|gurgaon|gurugram|kolkata|ahmedabad|kochi|coimbatore|thiruvananthapuram|jaipur|chandigarh|indore|nagpur)\b/i,
  'united states': /\b(new york|san francisco|seattle|austin|dallas|chicago|boston|atlanta|denver|los angeles|washington dc)\b/i,
  'united kingdom': /\b(london|manchester|edinburgh|birmingham|leeds|glasgow)\b/i
};
// #670: Title-cased known country from a location string, or '' when the tail is just a city/region
// ("Greater Melbourne Area"). Only values that resolve through COUNTRY_ALIASES count as countries.
var KNOWN_COUNTRY_SET = {};
Object.keys(COUNTRY_ALIASES).forEach(function (k) { KNOWN_COUNTRY_SET[COUNTRY_ALIASES[k]] = 1; });
function knownCountryFromLocation(loc) {
  var tail = String(loc || '').split(',').pop().trim();
  var c = canonCountry(tail);
  if (!c || !KNOWN_COUNTRY_SET[c]) {
    c = '';
    Object.keys(COUNTRY_CITY_HINTS).forEach(function (k) { if (!c && COUNTRY_CITY_HINTS[k].test(String(loc || ''))) c = k; });
    if (!c && /\b(sydney|melbourne|brisbane|perth|adelaide|canberra|queensland|new south wales|tasmania)\b/i.test(String(loc || ''))) c = 'australia';
  }
  return c ? c.replace(/\b\w/g, function (ch) { return ch.toUpperCase(); }).replace(/\bOf\b/, 'of') : '';
}
function canonCountry(c) {
  var s = String(c || '').trim().toLowerCase();
  if (!s) return '';
  if (COUNTRY_ALIASES[s]) return COUNTRY_ALIASES[s];
  // regex fallbacks for punctuated forms
  if (/^(us|usa|u\.s\.a?\.?|united states( of america)?)$/.test(s)) return 'united states';
  if (/^(uk|u\.k\.|united kingdom|great britain|england|scotland|wales)$/.test(s)) return 'united kingdom';
  if (/^ca$|^canada$/.test(s)) return 'canada';
  return s;
}

// Derive a profile's country from its explicit country field, else the tail of its location
function profileCountry(p) {
  if (p.country) return canonCountry(p.country);
  var loc = String(p.location || '').trim();
  if (!loc) return '';
  var tail = loc.split(',').pop().trim();
  return canonCountry(tail);
}

// Returns { factor, sameCountry, profCountry, note }
function locationFit(req, profile) {
  var jobCountry = canonCountry(req.country || '');
  var profCountry = profileCountry(profile);
  var remote = jobIsRemote(req);
  var band = remote === true ? LOC_PENALTY.remote : (remote === false ? LOC_PENALTY.onsite : LOC_PENALTY.unknown);

  // If we can't tell either side's country, don't penalize — we have no evidence.
  if (!jobCountry || !profCountry) {
    return { factor: 1, sameCountry: null, profCountry: profCountry, note: '' };
  }
  if (jobCountry === profCountry) {
    return { factor: band.sameCountry, sameCountry: true, profCountry: profCountry, note: '' };
  }
  // #634: the posting itself says offshore/nearshore is accepted — a different country is not a penalty.
  if (String(req.offshoreOk || '') === 'yes') {
    return { factor: 1, sameCountry: false, profCountry: profCountry, note: 'Different country — posting accepts offshore, no penalty' };
  }
  var pretty = profCountry.replace(/\b\w/g, function (m) { return m.toUpperCase(); });
  var jobPretty = jobCountry.replace(/\b\w/g, function (m) { return m.toUpperCase(); });
  var note = remote === true
    ? 'Different country (' + pretty + ' vs ' + jobPretty + ') — role is remote, so workable'
    : 'Different country (' + pretty + ' vs ' + jobPretty + ') — on-site/hybrid role, placement unlikely';
  return { factor: band.otherCountry, sameCountry: false, profCountry: profCountry, note: note };
}

// ---------------------------------------------------------------------------
// Build Apify search keywords from job requirements
// ---------------------------------------------------------------------------
// Default sourcing config — how many profiles to fetch per keyword variant.
// LinkedIn headlines say "Consultant" far more often than "Contractor" (~70/30),
// so we weight the fetch accordingly. Tunable via the settings collection.
const DEFAULT_SOURCING = {
  variants: [
    { suffix: 'Consultant', limit: 35 },
    { suffix: 'Contractor', limit: 15 },
    // Contract-intent variants: surface people already signalling independent/contract
    // work — the population the bench converts fastest. Modest limits control cost.
    { suffix: 'Freelance', limit: 10 },
    { suffix: 'Independent Consultant', limit: 10 }
  ]
};

// Signals that a profile is contract-oriented (headline/summary/about text).
const CONTRACT_INTENT_RE = /freelanc|independent\s+consultant|contract(?:or|ing)?|open\s+to\s+(?:contract|work)|c2c|corp[\s-]*to[\s-]*corp|immediate\s+joiner|available\s+for\s+(?:projects|consulting)|hire\s+me/i;

async function getSourcingConfig(db) {
  try {
    var s = await db.collection('settings').findOne({ _id: 'match_sourcing' });
    if (s && Array.isArray(s.variants) && s.variants.length) return { variants: s.variants };
  } catch (e) {}
  return DEFAULT_SOURCING;
}

// US state abbreviations + names, used to sanity-check a job's detectedCountry.
const US_STATE_CODES = /\b(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b/;
const US_STATE_NAMES = /\b(California|Texas|New York|Florida|Illinois|Virginia|Washington|Georgia|Massachusetts|Colorado|Arizona|Ohio|Michigan|Pennsylvania|Maryland|Minnesota|Oregon|Nevada|Utah|Missouri|Indiana|Wisconsin|Tennessee|Alabama|Connecticut|New Jersey|North Carolina|South Carolina)\b/i;

// A "CA" in "Santa Ana, CA" means California, not Canada. When the job's own location text
// clearly names a US state, prefer United States over a contradicting detectedCountry.
function resolveSearchCountry(req) {
  var detected = (req.country || '').trim();
  var loc = (req.location || '').trim();
  if (!loc) return detected;
  var looksUS = US_STATE_NAMES.test(loc) || US_STATE_CODES.test(loc.toUpperCase()) || /\b(USA|U\.S\.A?\.?|United States)\b/i.test(loc);
  if (looksUS && /^canada$/i.test(detected)) return 'United States';
  return detected || (looksUS ? 'United States' : '');
}

// #406: Firms that bill their employees out to clients. Someone permanently employed here is
// not "unavailable" — they're reachable via a SUB-CONTRACT with their employer.
const CONSULTING_FIRM_HINTS = /\b(consult|consulting|consultancy|advisory|staffing|recruit|resourcing|talent|solutions|services|technologies|technology|systems|infotech|softech|labs|partners|associates|group|global|outsourc|managed services|msp|mssp|systems integrator|si\b)\b/i;
const KNOWN_CONSULTANCIES = /\b(accenture|deloitte|kpmg|pwc|pricewaterhouse|ey\b|ernst\s*&?\s*young|mckinsey|bain|bcg|capgemini|cognizant|infosys|wipro|tcs|tata consultancy|hcl|tech mahindra|ltimindtree|mindtree|mphasis|persistent|zensar|birlasoft|coforge|hexaware|virtusa|ust global|globant|epam|luxoft|thoughtworks|slalom|booz allen|leidos|caci|saic|mantech|peraton|optiv|kudelski|nccgroup|ncc group|trustwave|secureworks|kroll|stroz|mandiant|crowdstrike services|ibm|dxc|atos|ntt data|fujitsu|unisys|cgi\b|sopra|inetum)\b/i;

function detectEngagementType(profile) {
  var sig = profile.contractorSignal || {};
  if (sig.likely) return 'Contractor';                       // self-declared independent

  var co = (profile.currentCompany || '').trim();
  var headline = (profile.headline || '') + ' ' + (profile.currentRole || '');
  if (co) {
    // Employed at a consultancy/services firm → sub-contractable through that firm
    if (KNOWN_CONSULTANCIES.test(co) || CONSULTING_FIRM_HINTS.test(co)) return 'Sub-Contractor';
  }
  // Headline says "Consultant at X" but X isn't obviously a firm — still likely billable
  if (/\bconsultant\b/i.test(headline) && co) return 'Sub-Contractor';
  if (co) return 'Permanent';
  return 'Unknown';
}
// Analyst" wins over "Security Analyst", and "Cloud Security Architect" over "Security Architect".
// Canonical cybersecurity roles we source for. Longest first so "Security Operations Center
// Analyst" wins over "Security Analyst", and "Cloud Security Architect" over "Security Architect".
const CANONICAL_ROLES = [
  'Security Operations Center Analyst', 'Security Operations Engineer', 'Security Operations Analyst',
  // #598: technology-qualified and cloud roles so "AWS Security Architect" / "Splunk Engineer" are kept whole
  'AWS Security Architect', 'Azure Security Architect', 'GCP Security Architect', 'AWS Security Engineer', 'Azure Security Engineer',
  'Cloud Security Consultant', 'Security Solutions Architect', 'Enterprise Security Architect', 'Zero Trust Architect',
  'Cloud Solutions Architect', 'Cloud Architect', 'Cloud Engineer', 'Splunk Architect', 'Splunk Engineer', 'Splunk Administrator',
  'SIEM Architect', 'SIEM Engineer', 'Microsoft Sentinel Engineer', 'Sentinel Engineer', 'SOAR Engineer', 'EDR Engineer',
  'Cloud Security Architect', 'Cloud Security Engineer', 'Application Security Engineer',
  'Information Security Analyst', 'Information Security Engineer', 'Information Security Manager',
  'Cyber Security Architect', 'Cyber Security Engineer', 'Cyber Security Analyst', 'Cyber Security Consultant',
  'Cybersecurity Architect', 'Cybersecurity Engineer', 'Cybersecurity Analyst', 'Cybersecurity Consultant',
  'Incident Response Analyst', 'Incident Response Engineer', 'Threat Intelligence Analyst',
  'Threat Detection Engineer', 'Detection Engineer', 'Vulnerability Management Analyst',
  'Penetration Tester', 'Security Architect', 'Security Engineer', 'Security Analyst',
  'Security Consultant', 'Security Administrator', 'SOC Analyst', 'SOC Engineer',
  'Network Security Engineer', 'Identity and Access Management Engineer', 'IAM Engineer',
  'GRC Analyst', 'Compliance Analyst', 'Risk Analyst', 'Security Manager', 'Security Specialist',
  'DevSecOps Engineer', 'Malware Analyst', 'Forensics Analyst', 'Digital Forensics Analyst',
  'Security Researcher', 'Red Team Operator', 'Blue Team Analyst', 'Purple Team Engineer'
].sort(function (a, b) { return b.length - a.length; });

// Job-board titles are noisy: ". Security Architect- On Site- Santa Ana, CA", "Sr. SOC Analyst (Remote) - W2".
// Pull the canonical role out rather than trying to scrub arbitrary junk.
function buildSearchRole(req) {
  var raw = (req.role || '').trim();
  if (!raw) return 'Cybersecurity Engineer';

  // Normalize separators/punctuation so "Architect-" and "Architect," both tokenize cleanly
  var norm = raw
    .replace(/[\u2010-\u2015]/g, '-')            // unicode dashes → hyphen
    .replace(/[(){}\[\]]/g, ' ')                  // brackets → space
    .replace(/[-–—/|,;:]+/g, ' ')                 // separators → space
    .replace(/[^\w\s.+#]/g, ' ')                  // strip other punctuation
    .replace(/\s+/g, ' ')
    .trim();

  // 1) Exact canonical role match (case-insensitive, whole-phrase)
  for (var i = 0; i < CANONICAL_ROLES.length; i++) {
    var cr = CANONICAL_ROLES[i];
    var re = new RegExp('(^|\\s)' + cr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|\\s)', 'i');
    if (re.test(norm)) return cr;
  }

  // 2) Fallback: strip common noise, then keep the first 2-4 meaningful words
  var NOISE = /\b(on\s?site|onsite|remote|hybrid|contract|contractor|consultant|freelance|full\s?time|part\s?time|w2|c2c|1099|corp\s?to\s?corp|urgent|hiring|immediate|opening|position|role|job|opportunity|needed|required|us|usa|united states|canada|uk|senior|junior|lead|principal|staff|sr|jr|i{1,3}|iv|v|l[1-4]|level\s*[1-4]|ii|iii)\b/gi;
  var STATE = /\b(a[klrz]|c[aot]|d[ce]|fl|ga|hi|i[adln]|k[sy]|la|m[adeinost]|n[cdehjmvy]|o[hkr]|pa|ri|s[cd]|t[nx]|ut|v[at]|w[aivy])\b/gi;
  var cleaned = norm
    .replace(NOISE, ' ')
    .replace(STATE, ' ')                          // drop trailing state codes like "CA"
    .replace(/\b\d+\b/g, ' ')                     // drop bare numbers
    .replace(/\s+/g, ' ')
    .trim();

  if (!cleaned) return 'Cybersecurity Engineer';
  var words = cleaned.split(' ').filter(function (w) { return w.length > 1; });
  if (!words.length) return 'Cybersecurity Engineer';
  return words.slice(0, 4).join(' ');
}

// #598: a title like "Cloud Architect | AWS Security Architect" names TWO roles. Split on | / , "or" "&"
// and build a search role for each alternative (max 3, de-duplicated) instead of collapsing to one.
var TECH_QUAL = /\b(aws|azure|gcp|google cloud|splunk|sentinel|microsoft sentinel|qradar|crowdstrike|palo alto|okta|sailpoint|cyberark|zscaler|oci|kubernetes|k8s|devsecops|zero trust|sap|servicenow)\b/i;
function buildSearchRoles(req) {
  var raw = String(req.role || '').trim();
  var parts = raw.split(/\s*(?:\||\/|,|;|\bor\b|&|\band\b)\s*/i).map(function (p) { return p.trim(); }).filter(Boolean);
  if (parts.length < 2) parts = [raw];
  var out = [], seen = {};
  var canonSet = {}; CANONICAL_ROLES.forEach(function (c) { canonSet[c.toLowerCase()] = 1; });
  parts.forEach(function (p) {
    var r = buildSearchRole({ role: p });
    // drop alternatives that were pure noise ("Contract", "Remote") or collapsed to a lone generic word ("Risk")
    if (parts.length > 1) {
      if (r === 'Cybersecurity Engineer' && !/engineer/i.test(p)) return;
      if (r.split(' ').length < 2 && !canonSet[r.toLowerCase()]) return;
    }
    // keep a technology qualifier that directly precedes the canonical role ("AWS Security Architect")
    var m = p.match(TECH_QUAL);
    if (m && r.toLowerCase().indexOf(m[0].toLowerCase()) < 0 && new RegExp(m[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s+' + r.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i').test(p)) r = m[0] + ' ' + r;
    var k = r.toLowerCase();
    if (!seen[k] && out.length < 3) { seen[k] = 1; out.push(r); }
  });
  return out.length ? out : [buildSearchRole(req)];
}
// Build the per-variant search targets, e.g.
//   [{ keyword: 'Security Architect Consultant', limit: 35 }, { keyword: '... Contractor', limit: 15 }]
// NOTE: the Apify actor applies `limit` PER KEYWORD, so each variant is fetched separately.
// With several roles the per-keyword limits are divided so the total fetch (and Apify cost) stays the same.
function buildSearchTargets(req, sourcing) {
  var roles = buildSearchRoles(req);
  var variants = (sourcing.variants || DEFAULT_SOURCING.variants);
  var out = [];
  roles.forEach(function (role) {
    variants.forEach(function (v) {
      var lim = Math.max(5, Math.ceil(v.limit / roles.length));
      out.push({ keyword: (role + ' ' + v.suffix).trim(), limit: lim });
    });
  });
  return out;
}

// ---------------------------------------------------------------------------
// MAIN HANDLER
// ---------------------------------------------------------------------------
exports.handler = async function (event) {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: hdrs, body: '' };
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers: hdrs, body: JSON.stringify({ error: 'POST only' }) };

  var authUser = validateToken(event);
  if (!authUser || !authUser.email) return { statusCode: 401, headers: hdrs, body: JSON.stringify({ error: 'Invalid token' }) };

  var body;
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Bad JSON' }) }; }
  var action = body.action;

  try {
    var db = await getDb();
    await loadMatchConfig(db);   // #689: threshold from configuration
    var jobsCol = db.collection('jobs');
    var cacheCol = db.collection(CACHE_COLLECTION);
    var weights = DEFAULT_WEIGHTS;
    // #619: the Entra token carries no role — load it from the users collection (setCandidateStage checked
    // authUser.role, which was always undefined, so every stage change failed with "Manager role or above required")
    try { var uDoc = await db.collection('users').findOne({ email: new RegExp('^' + authUser.email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i') }, { projection: { role: 1, status: 1 } }); authUser.role = (uDoc && uDoc.role) || ''; } catch (e) { authUser.role = ''; }

    // Resolve the job requirements from jobId
    async function getReq(jobId) {
      var ObjectId = require('mongodb').ObjectId;
      var job = null;
      try { job = await jobsCol.findOne({ _id: new ObjectId(jobId) }); } catch (e) {}
      if (!job) job = await jobsCol.findOne({ jobId: jobId });
      if (!job) return null;
      return extractJobRequirements(job);
    }

    // ---- ACTION: matchCached — score already-cached profiles for this job ----
    if (action === 'recalcExperience') {
      // #459 backfill: recompute yearsExperience for every stored consultant from their
      // saved position history — no re-fetch needed. Pure CPU + one bulk write.
      var reDocs = await cacheCol.find({ experience: { $exists: true, $type: 'array', $ne: [] } })
        .project({ experience: 1, yearsExperience: 1, summary: 1, headline: 1, yearsManual: 1 }).toArray();
      var reOps = [], unchanged = 0;
      reDocs.forEach(function (dc) {
        if (dc.yearsManual) { unchanged++; return; }   // user-set values always win
        var ny = Math.max(computeYearsFromExperience(dc.experience),
          statedYears((dc.summary || '') + ' ' + (dc.headline || '')));
        if (ny > 0 && ny !== dc.yearsExperience) {
          reOps.push({ updateOne: { filter: { _id: dc._id }, update: { $set: { yearsExperience: ny } } } });
        } else { unchanged++; }
      });
      if (reOps.length) await cacheCol.bulkWrite(reOps, { ordered: false });
      var totalDocs = await cacheCol.countDocuments({});
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        checked: reDocs.length, updated: reOps.length, unchanged: unchanged,
        noData: totalDocs - reDocs.length
      }) };
    }

    if (action === 'matchCached') {
      var req = await getReq(body.jobId);
      if (!req) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };

      var page = body.page || 0;
      // Pull cached profiles that haven't been scored for this job yet, plus already-scored ones
      // Three targeted fetches, merged and deduped — a single blind window misses exactly
      // the profiles that matter once the collection outgrows it:
      //   (1) managed consultants (your bench) ALWAYS load — they are the proposable people;
      //   (2) same-country profiles ALWAYS load — the only ones an onsite job can use;
      //   (3) the general window fills the rest.
      var MC_PROJ = { projection: { 'resume.data': 0 } };   // #718: resume files are not needed for matching
      var mcFetches = [ cacheCol.find({ managed: true }, MC_PROJ).limit(1000).toArray() ];   // #642: bench is never truncated
      // #535: the popup's From selector overrides which country gets priority scoring
      var mcPrefer = String(body.preferCountry || '').trim();
      var mcCountryForPool = mcPrefer || req.country;
      try {
        if (mcCountryForPool) {
          var cRe = new RegExp(mcCountryForPool.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
          mcFetches.push(cacheCol.find({ $or: [ { country: cRe }, { location: cRe } ] }, MC_PROJ).limit(1500).toArray());   // #642
        }
      } catch (e) {}
      mcFetches.push(cacheCol.find({}, MC_PROJ).sort({ fetchedAt: -1, _id: -1 }).limit(2500).toArray());   // #642: was 600 — profiles beyond that could never be scored
      var mcParts = await Promise.all(mcFetches);
      var mcDbg = { pool: 0, prefer: mcPrefer || '', preferBatch: (mcParts[1] || []).length, newScored: 0, skippedCached: 0, firstTen: [] };
      var mcSeen = {}, cached = [];
      mcParts.forEach(function (part) {
        part.forEach(function (p) {
          var k = String(p._id);
          if (mcSeen[k]) return;
          mcSeen[k] = 1; cached.push(p);
        });
      });
      // #595a: an explicit From:<country> is a FILTER, not just a priority — only profiles located in that
      // country are listed and scored. (Blank = job's country = old behaviour: priority order, all countries.)
      if (mcPrefer) {
        var mcOnly = canonCountry(mcPrefer);
        cached = cached.filter(function (p) { return profileCountry(p) === mcOnly; });
        mcDbg.strictCountry = mcOnly; mcDbg.poolAfterCountryFilter = cached.length;
      }
      // Scoring order: same-country first, and within each country group the bench
      // (managed) before scraped prospects.
      try {
        var mcJobCountry = canonCountry(mcCountryForPool || '');   // #535: preferred country sorts first
        // #538: within the preferred country, JOB-RELEVANT profiles score first —
        // key terms from the job's title + skills (e.g. "splunk", "siem", "soc") are
        // checked against the profile's role/skills/certs, then newest-fetched first.
        var mcTerms = [];
        (String(req.title || '').toLowerCase().split(/[^a-z0-9+#]+/)).forEach(function (t) { if (t.length > 2 && ['the','and','for','with','analyst','engineer','senior','junior'].indexOf(t) < 0) mcTerms.push(t); });
        ((req.skills || []).slice(0, 12)).forEach(function (t) { t = String(t).toLowerCase(); if (t.length > 2) mcTerms.push(t); });
        var mcHit = function (p) {
          if (!mcTerms.length) return 0;
          var hay = ((p.currentRole || '') + ' ' + (p.headline || '') + ' ' + (p.skills || []).join(' ') + ' ' + (p.certifications || []).join(' ')).toLowerCase();
          for (var q = 0; q < mcTerms.length; q++) { if (hay.indexOf(mcTerms[q]) >= 0) return 0; }
          return 1;
        };
        cached.sort(function (a, b) {
          var ac = (mcJobCountry && profileCountry(a) === mcJobCountry) ? 0 : 1;
          var bc = (mcJobCountry && profileCountry(b) === mcJobCountry) ? 0 : 1;
          if (ac !== bc) return ac - bc;
          var ah = mcHit(a), bh = mcHit(b);
          if (ah !== bh) return ah - bh;
          var au = (a.source === 'upwork') ? 0 : 1, bu = (b.source === 'upwork') ? 0 : 1;   // #540: proven contractors first on contract jobs
          if (au !== bu) return au - bu;
          var at = String(a.fetchedAt || a.createdAt || ''), bt = String(b.fetchedAt || b.createdAt || '');
          if (at !== bt) return bt.localeCompare(at);   // newest first
          return (a.managed ? 0 : 1) - (b.managed ? 0 : 1);
        });
      mcDbg.pool = cached.length;
      mcDbg.firstTen = cached.slice(0, 10).map(function (p) { return (p.name || '?') + '|' + (p.country || (p.location || '').split(',').pop().trim() || '?'); });

      } catch (e) { /* ordering is an optimization; never fail the match */ }
      if (!cached.length) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ matches: [], page: page, hasMore: false, cachedCount: 0, needsTopUp: true }) };
      }

      // Separate profiles already scored for this job (stored in matchCache) vs not
      var toScore = [];
      var preScored = [];
      cached.forEach(function (p) {
        var mc = (p.matchCache || {})[req.jobId] || (p.jobMatchCache || {})[req.jobId];   // #491: union
        // Re-score anything cached before the current scoring version (e.g. entries saved
        // before the location penalty existed), otherwise stale scores would persist forever.
        // #634: a cached score whose requirement fingerprint no longer matches (job edited, offshore verdict
        // changed) is stale — re-score it instead of showing a number computed against the old requirement.
        if (mc && mc.v === SCORING_VERSION && (!mc.reqHash || mc.reqHash === req.reqHash)) {
          // #685: a consultant-side constraint added after scoring must still gate the cached pair
          var gNow = applyHardGates(req, p);
          if (!gNow.passed && !mc.gated) { preScored.push({ profile: p, overall: 0, dimensions: {}, reason: 'Gated: ' + gNow.reasons.join('; '), flags: gNow.flags, gatedOut: true, locationFit: { sameCountry: false, factor: 0, profileCountry: p.country, baseScore: 0 } }); return; }
          // locationFit isn't stored in the cache entry — recompute it (cheap, deterministic)
          // so the in-country count and the UI badge work for cached results too.
          var lfC = locationFit(req, p);
          preScored.push({
            profile: p, overall: mc.overall, dimensions: mc.dimensions, reason: mc.reason,
            locationFit: { sameCountry: lfC.sameCountry, factor: lfC.factor, profileCountry: lfC.profCountry,
                           baseScore: lfC.factor ? Math.round(mc.overall / lfC.factor) : mc.overall }
          });
        } else {
          toScore.push(p);
        }
      });

      // #718: a profile whose scoring failed twice for this job waits at the back of the queue - otherwise a few
      // profiles that always fail sit at the front, get picked on every pass, and "Score more" never advances
      var mcFailN = function (p) { return ((p.matchFail || {})[req.jobId]) || 0; };
      var mcRetryLater = toScore.filter(function (p) { return mcFailN(p) >= 2; });
      if (mcRetryLater.length) toScore = toScore.filter(function (p) { return mcFailN(p) < 2; }).concat(mcRetryLater);
      // #456: pure page navigation — return existing scores, never start scoring.
      if (body.noScore) { toScore = []; }
      // Score the unscored ones — but CAP per request to stay under Netlify's 26s limit.
      // Score in small sub-batches, persisting each, so a timeout doesn't lose all progress.
      // #416: Don't grind through the entire cache. Two stopping rules:
      //   1. EVAL_CAP — never evaluate more than N profiles in one Match run.
      //   2. Enough matches — once we have (page+1)*PAGE_SIZE matches, the current page is
      //      full, so stop. Further scoring happens only when the user asks (Next / Fetch More).
      // Both are overridable per-request so "Next" can push further into the cache.
      var EVAL_CAP = Math.min(parseInt(body.evalCap) || 50, 3000);  // #642: was 600 — 'Score 50 more' silently stopped at 600 of a larger cache
      var NEED_MATCHES = (page + 1) * PAGE_SIZE;

      var SCORE_CAP = 16;   // #540: fewer clicks to verdicts
      var newlyScored = [];
      var moreToScore = false;
      var scoreError = null, failedCount = 0, softError = null;   // #718, #725
      var evaluated = preScored.length;   // cached scores already count toward the cap

      // Already have a full page from cache alone? Don't score anything new.
      var haveNow = preScored.filter(function (m) { return m.overall >= MATCH_THRESHOLD; }).length;
      // #537: an explicit Score-more click (forceScore) overrides the page-full stop —
      // the user is deliberately spending to look deeper (e.g. From:India after 10 US matches).
      if (haveNow >= NEED_MATCHES && !body.forceScore) {
        toScore = [];
        moreToScore = false;
      } else if (evaluated >= EVAL_CAP) {
        // Cap already consumed by cached entries — offer to continue, but don't spend now.
        moreToScore = toScore.length > 0;
        toScore = [];
      } else if (toScore.length) {
        // Only score up to what the cap allows, and never more than SCORE_CAP per request.
        var roomLeft = EVAL_CAP - evaluated;
        var budget = Math.max(0, Math.min(SCORE_CAP, roomLeft));
        if (toScore.length > budget) { moreToScore = true; toScore = toScore.slice(0, budget); }
      }
      var attempted = toScore.length;   // #684: how many we tried to score in THIS pass

      if (typeof mcDbg !== 'undefined') { mcDbg.evalCap = EVAL_CAP; mcDbg.toScoreLen = toScore.length; }
      if (toScore.length) {
        var gated = toScore.map(function (p) { return { p: p, gate: applyHardGates(req, p) }; });
        var passing = gated.filter(function (g) { return g.gate.passed; }).map(function (g) { return g.p; });
        if (typeof mcDbg !== 'undefined') {
          mcDbg.gatedOut = gated.length - passing.length;
          mcDbg.gateReasons = gated.filter(function (g) { return !g.gate.passed; }).slice(0, 3).map(function (g) { return (g.p.name || '?') + ': ' + g.gate.reasons.join('; '); });
          mcDbg.reqGates = { clearance: !!req.requiresClearance, citizen: !!req.requiresCitizen };
        }
        // #643: a profile that fails the hard gates is still EVALUATED — persist a zero-score cache entry so it
        // counts toward the cap and is not re-picked on every request. Without this, a job whose gates reject most
        // of the pool made "Score 50 more" spin on the same 16 profiles with the counter never moving.
        var gatedOutList = gated.filter(function (g) { return !g.gate.passed; });
        for (var gi = 0; gi < gatedOutList.length; gi++) {
          var gp = gatedOutList[gi].p, gEntry = { overall: 0, dimensions: {}, reason: 'Gated: ' + gatedOutList[gi].gate.reasons.join('; '), flags: gatedOutList[gi].gate.flags || [], gated: true, scoredAt: new Date(), v: SCORING_VERSION, reqHash: req.reqHash };
          try { await cacheCol.updateOne({ _id: gp._id }, { $set: { ['matchCache.' + req.jobId]: gEntry } }); } catch (e) {}
          newlyScored.push({ profile: gp, overall: 0, dimensions: {}, reason: gEntry.reason, flags: gEntry.flags, gated: true });
        }
        try {
          // #564: sub-batches run in PARALLEL (sequential runs hit the gateway's ~26s kill);
          // results persist per profile as each batch settles.
          var SUB = 4;
          var chunks = [];
          for (var b = 0; b < passing.length; b += SUB) chunks.push(passing.slice(b, b + SUB));
          var settled = await Promise.allSettled(chunks.map(function (ch) { return scoreProfilesBatch(req, ch, weights); }));
          for (var sbi = 0; sbi < settled.length; sbi++) {
            if (settled[sbi].status !== 'fulfilled') {
              var errTxt = String((settled[sbi].reason && settled[sbi].reason.message) || settled[sbi].reason).slice(0, 300);
              moreToScore = true; if (typeof mcDbg !== 'undefined') mcDbg.scoreErr = errTxt;
              // #725: a broken answer, a timeout or a busy service is temporary - the profiles wait for a later pass
              // without an error on screen. Only a fault that retrying cannot fix (billing, key, model) is reported.
              if (/unparseable|timed out|overloaded|rate.?limit|529|500|502|503|504|request failed/i.test(errTxt)) { softError = errTxt; } else { scoreError = errTxt; }
              failedCount += chunks[sbi].length;
              try { await cacheCol.updateMany({ _id: { $in: chunks[sbi].map(function (x) { return x._id; }) } }, { $inc: { ['matchFail.' + req.jobId]: 1 } }); } catch (ef) {}   // #718
              continue;
            }
            var llmScored = settled[sbi].value || [];
            if (llmScored.length < chunks[sbi].length) {   // #725: some profiles of this batch got no score even after the retries
              var gotIds = {}; llmScored.forEach(function (x) { gotIds[String(x.profile.sourceId)] = 1; });
              var missed = chunks[sbi].filter(function (x) { return !gotIds[String(x.sourceId)]; });
              failedCount += missed.length; moreToScore = true; softError = softError || 'no score returned for some profiles';
              try { await cacheCol.updateMany({ _id: { $in: missed.map(function (x) { return x._id; }) } }, { $inc: { ['matchFail.' + req.jobId]: 1 } }); } catch (ef2) {}
            }
            for (var i = 0; i < llmScored.length; i++) {
              var r = llmScored[i];
              var gate = gated.find(function (g) { return g.p.sourceId === r.profile.sourceId; });
              var entry = { overall: r.overall, dimensions: r.dimensions, reason: r.reason, flags: gate ? gate.gate.flags : [], scoredAt: new Date(), v: SCORING_VERSION, reqHash: req.reqHash };
              newlyScored.push({ profile: r.profile, overall: r.overall, dimensions: r.dimensions, reason: r.reason, flags: entry.flags });
              try { await cacheCol.updateOne({ _id: r.profile._id }, { $set: { ['matchCache.' + req.jobId]: entry } }); } catch (e) {}
              // #577: sync this job's saved candidate list with the fresh score
              try {
                var jcol577 = db.collection('jobs');
                if ((r.overall || 0) >= MATCH_THRESHOLD) {
                  await jcol577.updateOne({ jobId: req.jobId, 'candidateProfiles.sourceId': r.profile.sourceId }, { $set: { 'candidateProfiles.$.overall': r.overall || 0, 'candidateProfiles.$.rescoredAt': new Date() } });
                } else {
                  await jcol577.updateOne({ jobId: req.jobId }, { $pull: { candidateProfiles: { sourceId: r.profile.sourceId } } });
                }
              } catch (e577) {}
            }
          }
          gated.filter(function (g) { return !g.gate.passed; }).forEach(function (g) {
            newlyScored.push({ profile: g.p, overall: 0, dimensions: {}, reason: 'Disqualified: ' + g.gate.reasons.join('; '), flags: g.gate.flags, gatedOut: true });
          });
        } catch (scErr) {
          // A sub-batch failed (e.g. timeout). Earlier sub-batches are saved; signal retry.
          scoreError = scErr.message;
          moreToScore = true;
          if (typeof mcDbg !== 'undefined') mcDbg.scoreErr = String(scErr.message || scErr).slice(0, 300);
        }
      }

      var all = preScored.concat(newlyScored)
        .filter(function (m) { return m.overall >= MATCH_THRESHOLD; })
        .sort(function (a, b) { return b.overall - a.overall; });

      var start = page * PAGE_SIZE;
      var pageItems = all.slice(start, start + PAGE_SIZE);

      // #416: separate "the client must keep polling to finish this page" from "there are
      // more cached profiles we COULD score if the user asks".
      //   keepScoring  -> auto-continue (we don't yet have a full page and budget remains)
      //   canScoreMore -> show a "Score more" affordance; do NOT auto-continue
      var pageIsFull = all.length >= (page + 1) * PAGE_SIZE;
      var unscoredLeft = cached.length - (preScored.length + newlyScored.length);
      var budgetUsed = (preScored.length + newlyScored.length) >= EVAL_CAP;
      // #684: a pass that attempted profiles but persisted none (model returned nothing usable for the whole batch,
      // or every result was dropped) must NOT ask the client to continue — the next pass would try the same
      // profiles and loop forever. Report it as stalled instead; the user can retry explicitly.
      var stalled = attempted > 0 && newlyScored.length === 0 && !scoreError;
      if (stalled) moreToScore = false;
      var keepScoring = moreToScore && (!pageIsFull || !!body.forceScore) && !budgetUsed && !scoreError && !stalled;   // #595c: Score-more runs to its cap
      var canScoreMore = (unscoredLeft > 0) && !keepScoring;

      return {
        statusCode: 200, headers: hdrs, body: JSON.stringify({
          matches: pageItems.map(formatMatch),
          // #432: compact list of the profiles scored in THIS batch (all of them, incl.
          // sub-threshold) so the UI can show each consultant ticking past with their score.
          justScored: newlyScored.map(function (m) {
            return {
              name: m.profile.name || '',
              role: m.profile.currentRole || m.profile.headline || '',
              country: (m.locationFit && m.locationFit.profileCountry) ? m.locationFit.profileCountry : (profileCountry(m.profile) || ''),
              overall: m.overall
            };
          }),
          // #402: the full ranked set (id + score only) so the client can ask the server to
          // add the next batch of 10 unsaved candidates without re-scoring.
          allMatchRefs: all.map(function (m) { return { sourceId: m.profile.sourceId, overall: m.overall }; }),
          page: page, hasMore: all.length > start + PAGE_SIZE,
          totalMatches: all.length, cachedCount: cached.length,
          // How many of the matches are actually in the job's own country? If zero, the UI
          // tells the user to source locally rather than silently showing foreign consultants.
          inCountryMatches: all.filter(function (m) { return m.locationFit && m.locationFit.sameCountry === true; }).length,
          jobCountry: req.country || '',
          evaluated: preScored.length + newlyScored.length, scoreError: (typeof scoreError !== 'undefined' ? scoreError : null), poolDebug: (typeof mcDbg!=="undefined"?(mcDbg.newScored=newlyScored.length,mcDbg.skippedCached=preScored.length,mcDbg):null),
          unscoredLeft: unscoredLeft > 0 ? unscoredLeft : 0,
          moreToScore: keepScoring,          // frontend auto-continues ONLY on this
          stalled: stalled, attempted: attempted,   // #684
          failedCount: failedCount,   // #718: profiles in this pass whose scoring call failed
          deferredNote: softError || null,   // #725: why they were deferred (not shown as an error)
          canScoreMore: canScoreMore,        // offer a manual "score more" instead
          needsTopUp: all.length < PAGE_SIZE && !keepScoring && !canScoreMore
        })
      };
    }

    // ---- ACTION: startTopUp — kick off one Apify run PER keyword variant ----
    if (action === 'startTopUp') {
      var req2 = await getReq(body.jobId);
      if (!req2) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      if (!APIFY_TOKEN) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'APIFY_API_TOKEN not configured' }) };

      var sourcing = await getSourcingConfig(db);
      var targets = buildSearchTargets(req2, sourcing);
      // The job's detectedCountry is occasionally wrong (e.g. "Santa Ana, CA" read as Canada).
      // If the job's own location text names a US state or "United States", trust that instead.
      // Country override (e.g. build an India bench against a US job's keywords). Falls back
      // to the job's own country when not provided.
      var searchCountry = (body.countryOverride && String(body.countryOverride).trim()) || resolveSearchCountry(req2);
      // Prefer LinkedIn geo IDs — the actor's place-name autocomplete is broken for country
      // names ("Couldn't look up location"), but raw geo IDs skip that lookup.
      var geoId = COUNTRY_GEO_IDS[canonCountry(searchCountry)] || '';
      var locations = geoId ? [geoId] : (searchCountry ? [searchCountry] : []);
      var runs = [];
      try {
        for (var t = 0; t < targets.length; t++) {
          var tgt = targets[t];
          // With a geo ID the actor's own filter works — keep the keyword clean. Only when we
          // lack a geo ID do we bake the country into the keyword as a soft filter. The
          // harvest-side country gate applies in both cases.
          var kw = tgt.keyword + (!geoId && searchCountry ? ' ' + searchCountry : '');
          var resp = await fetch('https://api.apify.com/v2/acts/' + PROFILE_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              action: 'get-profiles',
              keywords: [kw],                // one keyword per run — actor applies limit PER keyword
              limit: tgt.limit,
              location: locations,           // kept: harmless if ignored, useful if vendor fixes it
              profileFields: ['about', 'experience', 'skills', 'languages', 'organizations']
            })
          });
          var run = await resp.json();
          if (run.data && run.data.id) {
            runs.push({ runId: run.data.id, datasetId: run.data.defaultDatasetId, keyword: tgt.keyword, limit: tgt.limit, country: searchCountry || '' });
          } else if (!runs.length && t === targets.length - 1) {
            return { statusCode: 200, headers: hdrs, body: JSON.stringify({
              error: 'Failed to start profile fetch',
              apifyStatus: resp.status,
              detail: run && run.error ? (run.error.message || run.error.type || JSON.stringify(run.error)) : JSON.stringify(run).slice(0, 400),
              sentTargets: targets, sentLocation: locations
            }) };
          }
        }
        if (!runs.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No Apify runs could be started' }) };
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ runs: runs, targets: targets, searchCountry: searchCountry }) };
      } catch (e) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Start error: ' + e.message }) };
      }
    }

    // ---- ACTION: checkTopUp — poll ALL runs; when all done, cache their profiles ----
    if (action === 'checkTopUp') {
      var req3 = await getReq(body.jobId);
      if (!req3) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var runs = body.runs || (body.runId ? [{ runId: body.runId, datasetId: body.datasetId }] : []);
      if (!runs.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'No runs to check' }) };

      async function fetchWithTimeout(url, opts, ms) {
        var ctrl = new AbortController();
        var t = setTimeout(function () { ctrl.abort(); }, ms || 12000);
        try { var res = await fetch(url, Object.assign({}, opts, { signal: ctrl.signal })); return res; }
        finally { clearTimeout(t); }
      }

      // Pull a set of finished runs' datasets into the cache. Idempotent: profiles are
      // upserted by {source,sourceId}, so harvesting the same run twice is harmless.
      var rejectedOffCountry = 0, rejectedJunk = 0, replacedRuns = [];   // #659
      async function harvestRuns(runList) {
        var allNormalized = [];
        for (var rj = 0; rj < runList.length; rj++) {
          if (!runList[rj].datasetId) continue;
          try {
            var rResp = await fetchWithTimeout('https://api.apify.com/v2/datasets/' + runList[rj].datasetId + '/items?token=' + APIFY_TOKEN + '&format=json', {}, 12000);
            var raw = await rResp.json();
            // #659: the actor reports an unresolvable location as a single status row instead of profiles.
            // Retry that keyword once with the country baked into the keyword and no location filter.
            if (Array.isArray(raw) && raw.length === 1 && raw[0] && raw[0].status === 'NOT_FOUND' && /LOCATION_UNRESOLVED/i.test(String(raw[0].reason || '')) && !runList[rj].retried) {
              try {
                var rk = (runList[rj].keyword || '') + (runList[rj].country ? ' ' + runList[rj].country : '');
                var rr = await fetch('https://api.apify.com/v2/acts/' + PROFILE_ACTOR_ID + '/runs?token=' + APIFY_TOKEN, { method: 'POST', headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ action: 'get-profiles', keywords: [rk], limit: runList[rj].limit || 10, profileFields: ['about', 'experience', 'skills', 'languages', 'organizations'] }) });
                var rrun = await rr.json();
                if (rrun.data && rrun.data.id) {
                  replacedRuns.push({ index: rj, runId: rrun.data.id, datasetId: rrun.data.defaultDatasetId, keyword: runList[rj].keyword, limit: runList[rj].limit, country: runList[rj].country || '', retried: true });
                }
              } catch (eRetry) {}
              continue;
            }
            var norm = (raw || []).map(normalizeApifyProfile).filter(function (p) { return p.sourceId; });
            // Junk guard: the actor sometimes returns UI artifacts as "profiles"
            // (e.g. name "Add cover image", headline "Create a slideshow with").
            norm = norm.filter(function (p) {
              var blob = ((p.name || '') + ' ' + (p.headline || '')).toLowerCase();
              if (/add cover image|create a slideshow|see who you know/.test(blob)) { rejectedJunk++; return false; }
              if (!p.name && !p.headline) { rejectedJunk++; return false; }
              return true;
            });
            // Contract-intent tagging: mark profiles whose headline/summary signal
            // contract readiness, and hint engagementType so the existing Contractor
            // filter in the Consultants tab surfaces them. Never overrides a value a
            // user has already set.
            norm.forEach(function (p) {
              var blob = ((p.headline || '') + ' ' + (p.summary || '') + ' ' + (p.about || ''));
              if (CONTRACT_INTENT_RE.test(blob)) {
                p.contractSignal = true;
                if (!p.engagementType || p.engagementType === 'Unknown') p.engagementType = 'Contractor';
              }
            });
            // Country gate: the actor's location filter is unreliable, so enforce it here.
            // A run tagged with an expected country only admits profiles that resolve to it.
            var wantCountry = canonCountry(runList[rj].country || '');
            if (wantCountry) {
              norm = norm.filter(function (p) {
                var normLoc = normalizeLocationToEnglish(p.location || '');
                var pc = canonCountry(profileCountry({ location: normLoc }));
                if (pc === wantCountry) return true;
                // Bare-city locations ("Greater Bengaluru Area") carry no country — use hints.
                var hint = COUNTRY_CITY_HINTS[wantCountry];
                if (hint && hint.test(normLoc)) return true;
                rejectedOffCountry++; return false;
              });
            }
            allNormalized = allNormalized.concat(norm);
          } catch (e) { /* skip this dataset; others may still yield */ }
        }
        var seen = {}, deduped = [];
        allNormalized.forEach(function (p) { if (!seen[p.sourceId]) { seen[p.sourceId] = 1; deduped.push(p); } });
        if (!deduped.length) return 0;
        var ops = deduped.map(function (np) {
          return {
            updateOne: {
              filter: { source: np.source, sourceId: np.sourceId },
              update: {
                $set: {
                  name: np.name, headline: np.headline, location: np.location, industry: np.industry,
                  country: knownCountryFromLocation(np.location),   // #670: never leave country blank when the location names one
                  contractSignal: np.contractSignal || false,
                  linkedinUrl: np.linkedinUrl, profilePicture: np.profilePicture,
                  skills: np.skills, certifications: np.certifications, currentRole: np.currentRole,
                  currentCompany: np.currentCompany, yearsExperience: np.yearsExperience,
                  experience: np.experience, summary: np.summary, education: np.education, languages: np.languages,
                  contractorSignal: np.contractorSignal,
                  workAuthorization: np.workAuthorization, securityClearance: np.securityClearance,
                  availability: np.availability, rateExpectation: np.rateExpectation,
                  source: np.source, sourceId: np.sourceId, fetchedAt: np.fetchedAt
                },
                $setOnInsert: { createdAt: new Date(), matchCache: {}, engagementType: np.engagementType || 'Unknown' }
              },
              upsert: true
            }
          };
        });
        try { await cacheCol.bulkWrite(ops, { ordered: false }); } catch (e) {}
        // #603: LinkedIn localises city names/headlines to the scraping session's language — translate now,
        // so the profile is stored in English (location replaced, original kept in locationOrig).
        try {
          var tf = require('./translate-fields');
          var sids = deduped.filter(function (np) { return tf.hasNonLatin(np.location) || tf.hasNonLatin(np.headline) || tf.hasNonLatin(np.currentRole); }).map(function (np) { return np.sourceId; });
          if (sids.length) {
            var tdocs = await cacheCol.find({ sourceId: { $in: sids } }).project({ _id: 1 }).toArray();
            await tf.translateAfterHarvest(cacheCol, tdocs.map(function (d) { return d._id; }));
          }
        } catch (e) {}
        return deduped.length;
      }

      // Poll every run's status
      var allDone = true, anyFailed = [], statuses = [], doneRuns = [];
      for (var ri = 0; ri < runs.length; ri++) {
        try {
          var sResp = await fetchWithTimeout('https://api.apify.com/v2/actor-runs/' + runs[ri].runId + '?token=' + APIFY_TOKEN, {}, 8000);
          var sData = await sResp.json();
          var st = sData.data ? sData.data.status : 'UNKNOWN';
          statuses.push({ keyword: runs[ri].keyword || '', status: st });
          if (st === 'RUNNING' || st === 'READY') allDone = false;
          else if (st !== 'SUCCEEDED') anyFailed.push({ keyword: runs[ri].keyword, status: st });
          else doneRuns.push(runs[ri]);   // SUCCEEDED — safe to harvest now
        } catch (e) {
          allDone = false; // status check slow — keep polling
          statuses.push({ keyword: runs[ri].keyword || '', status: 'CHECKING' });
        }
      }

      // If some runs are still going, harvest whatever HAS finished so their profiles land
      // in the cache now. One slow run shouldn't block the other's results.
      if (!allDone) {
        var partial = 0;
        if (doneRuns.length) partial = await harvestRuns(doneRuns);
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({
          done: false, statuses: statuses, partialFetched: partial
        }) };
      }

      // All runs finished — harvest every successful dataset (shared, idempotent helper)
      var fetchedCount = await harvestRuns(runs);
      // #659: a run that failed on an unresolvable location was re-started without the location filter —
      // hand the replacement back so the client keeps polling instead of finishing with zero profiles.
      if (replacedRuns.length) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ done: false, replacedRuns: replacedRuns, fetched: fetchedCount,
          statuses: replacedRuns.map(function (r) { return { keyword: r.keyword, status: 'RETRYING without location filter' }; }) }) };
      }

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        done: true, fetched: fetchedCount, failedRuns: anyFailed,
        rejectedOffCountry: rejectedOffCountry, rejectedJunk: rejectedJunk,
        message: 'Fetched and cached ' + fetchedCount + ' profiles across ' + runs.length + ' searches.'
          + (rejectedOffCountry ? ' Rejected ' + rejectedOffCountry + ' off-country result' + (rejectedOffCountry > 1 ? 's' : '') + ' (actor location filter is unreliable — filtered server-side).' : '')
      }) };
    }

    // ---- #381: JOB CANDIDATES — matched profiles saved against a job ----
    // Stored on the job record as candidateProfiles: [{ sourceId, overall, addedAt }]
    // NOTE: jobId may be a Mongo _id OR the external jobId string — resolve both (like getReq).
    async function findJobDoc(jobId) {
      var ObjectId = require('mongodb').ObjectId;
      var jobsColL = db.collection('jobs');
      var j = null;
      try { j = await jobsColL.findOne({ _id: new ObjectId(jobId) }); } catch (e) {}
      if (!j) j = await jobsColL.findOne({ jobId: jobId });
      return j;
    }

    if (action === 'addCandidates') {
      var jobsCol = db.collection('jobs');
      var cands = body.candidates || [];
      if (!cands.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ added: 0 }) };
      var jobDoc = await findJobDoc(body.jobId);
      if (!jobDoc) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };

      // Attach to the job (dedupe by sourceId)
      var existing = jobDoc.candidateProfiles || [];
      var have = {}; existing.forEach(function (e) { have[e.sourceId] = 1; });
      var fresh = cands.filter(function (c) { return c.sourceId && !have[c.sourceId]; })
        .sort(function (a, b) { return (b.overall || 0) - (a.overall || 0); });

      // #402: add at most ADD_BATCH new candidates per Match run — repeated runs accumulate
      // (10, then 20, then 30 ...). Only ever the best-scoring unsaved ones.
      var ADD_BATCH = body.addBatch || PAGE_SIZE;
      var remaining = fresh.length - ADD_BATCH;
      fresh = fresh.slice(0, ADD_BATCH);
      if (!fresh.length) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ added: 0, total: existing.length, moreAvailable: 0 }) };
      }

      // Adopt the selected profiles into the managed consultant DB (so they can enter the pipeline)
      var pickedIds = fresh.map(function (c) { return c.sourceId; });
      var adoptOps = pickedIds.map(function (sid) {
        return {
          updateOne: {
            filter: { sourceId: sid },
            update: {
              $set: { managed: true, updatedAt: new Date() },
              $setOnInsert: { availability: 'available', pipelineStatus: 'none', createdAt: new Date() }
            }
          }
        };
      });
      try { await cacheCol.bulkWrite(adoptOps, { ordered: false }); } catch (e) {}
      // #406: classify engagement type (Contractor / Sub-Contractor / Permanent) where unset.
      // Sub-Contractor = employed by a consultancy or staffing firm, so reachable via their employer.
      try {
        var unset = await cacheCol.find({ sourceId: { $in: pickedIds }, engagementType: { $exists: false } }).toArray();
        if (unset.length) {
          var typeOps = unset.map(function (p) {
            return { updateOne: { filter: { _id: p._id }, update: { $set: { engagementType: detectEngagementType(p) } } } };
          });
          await cacheCol.bulkWrite(typeOps, { ordered: false });
        }
      } catch (e) {}

      var toAdd = fresh.map(function (c) { return { sourceId: c.sourceId, overall: c.overall || 0, addedAt: new Date(), addedBy: authUser ? authUser.email : '' }; });
      await jobsCol.updateOne({ _id: jobDoc._id }, { $push: { candidateProfiles: { $each: toAdd } } });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        added: toAdd.length,
        total: existing.length + toAdd.length,
        moreAvailable: remaining > 0 ? remaining : 0
      }) };
    }

    // ============ #582 PIPELINE STAGE per job-candidate pair ============
    if (action === 'setCandidateStage') {
      if (!/super_admin|admin|manager/.test(String(authUser.role || ''))) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Manager role or above required' }) };
      var STAGES = ['Shortlisted', 'Contacted', 'Screening', 'Submitted', 'Client Interview', 'Selected', 'Contracted', 'Rejected'];  // #648
      var stg = String(body.stage || ''); if (STAGES.indexOf(stg) === -1) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Invalid stage' }) };
      var jdS = await findJobDoc(body.jobId);
      if (!jdS) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      var who = authUser ? authUser.email : '';
      var setS = { 'candidateProfiles.$.stage': stg, 'candidateProfiles.$.stageAt': new Date(), 'candidateProfiles.$.stageBy': who, 'candidateProfiles.$.stageReason': String(body.reason || '').slice(0, 500) };
      var rS = await jobsCol.updateOne({ _id: jdS._id, 'candidateProfiles.sourceId': String(body.sourceId) }, { $set: setS, $push: { 'candidateProfiles.$.stageHistory': { stage: stg, at: new Date(), by: who, reason: String(body.reason || '').slice(0, 500) } } });
      // #604: activity entry so My Work's "last activity" reflects candidate movement
      try { var cpN = await cacheCol.findOne({ sourceId: String(body.sourceId) }, { projection: { name: 1 } }); await jobsCol.updateOne({ _id: jdS._id }, { $push: { comments: { text: 'Candidate ' + ((cpN && cpN.name) || body.sourceId) + ' → ' + stg + (body.reason ? ' (' + String(body.reason).slice(0, 120) + ')' : ''), author: who, system: true, createdAt: new Date() } }, $set: { lastActivityAt: new Date() } }); } catch (e) {}
      if (!rS.matchedCount) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Candidate not on this job' }) };
      // D-B conflict rule: Contracted here => annotate this consultant on every OTHER job (visible, never auto-rejected)
      var annotated = 0;
      if (stg === 'Contracted') {
        try {
          var ann = await jobsCol.updateMany({ _id: { $ne: jdS._id }, 'candidateProfiles.sourceId': String(body.sourceId) },
            { $set: { 'candidateProfiles.$[el].engagedElsewhere': { jobId: jdS.jobId || String(jdS._id), title: jdS.title || '', company: jdS.company || '', at: new Date() } } },
            { arrayFilters: [{ 'el.sourceId': String(body.sourceId) }] });
          annotated = ann.modifiedCount || 0;
        } catch (eA) {}
      }
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ ok: true, stage: stg, annotatedOtherJobs: annotated }) };
    }
    if (action === 'listCandidates') {
      var jd = await findJobDoc(body.jobId);
      if (!jd) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ candidates: [] }) };
      var cps = jd.candidateProfiles || [];
      if (!cps.length) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ candidates: [] }) };
      var ids = cps.map(function (c) { return c.sourceId; });
      var profs = await cacheCol.find({ sourceId: { $in: ids } }, { projection: { 'resume.data': 0 } }).toArray();   // #709
      var byId = {}; profs.forEach(function (p) { byId[p.sourceId] = p; });
      var reqL = null; try { reqL = await getReq(String(jd._id)); } catch (eL) {}
      var out = cps.map(function (c) {
        var p = byId[c.sourceId] || {};
        var mc = (p.matchCache && reqL) ? p.matchCache[reqL.jobId] : null;
        var scs = Array.isArray(p.screenings) ? p.screenings : [];
        var fresh = scs.filter(function (x) { return new Date(x.date || 0).getTime() > Date.now() - 365 * 24 * 3600 * 1000; });
        var best = fresh.length ? fresh.reduce(function (a, b) { return (b.pct || 0) > (a.pct || 0) ? b : a; }) : null;
        return {
          _id: p._id ? p._id.toString() : '', sourceId: c.sourceId, overall: c.overall, addedAt: c.addedAt,
          stage: c.stage || 'Shortlisted', stageAt: c.stageAt || null, stageReason: c.stageReason || '', engagedElsewhere: c.engagedElsewhere || null,
          screening: best ? { pct: best.pct, skillArea: best.skillArea, date: String(best.date || '').slice(0, 10) } : null,
          stale: !!(mc && reqL && mc.reqHash && mc.reqHash !== reqL.reqHash),
          // #650: score breakdown (as shown in Match Profiles) for the job popup and exports
          dimensions: (mc && mc.dimensions) || null, reason: (mc && mc.reason) || '', flags: (mc && mc.flags) || [],
          name: p.name || '(profile removed)', currentRole: p.currentRole || p.headline || '',
          currentRoleEn: p.currentRoleEn || p.headlineEn || '', locationEn: p.locationEn || '',   // #595b
          yearsExperience: (p.yearsExperience === undefined || p.yearsExperience === null) ? null : p.yearsExperience,
          currentCompany: p.currentCompany || '', location: p.location || '', country: p.country || '',
          engagementType: p.engagementType || (p.contractorSignal && p.contractorSignal.likely ? 'Contractor' : 'Unknown'),
          availability: p.availability || 'available', pipelineStatus: p.pipelineStatus || 'none',
          certifications: p.certifications || [], linkedinUrl: p.linkedinUrl || '',
          email: p.email || '', rateExpectation: p.rateExpectation || null   // #711: so the message window can address the consultant
        };
      }).sort(function (a, b) { return (b.overall || 0) - (a.overall || 0); });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ candidates: out }) };
    }

    if (action === 'removeCandidate') {
      var jr = await findJobDoc(body.jobId);
      if (!jr) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Job not found' }) };
      // #447: also remember the removal so reverse matching (matchJobs) won't re-add
      // this consultant to this job. Manual addCandidates deliberately ignores this list.
      await db.collection('jobs').updateOne({ _id: jr._id }, {
        $pull: { candidateProfiles: { sourceId: body.sourceId } },
        $addToSet: { candidatesRemoved: body.sourceId }
      });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ removed: true }) };
    }

    // ---- Stage 3: matchJobs — reverse matching, one consultant -> jobs in a time window ----
    // ============ #566 SCORE ONE CONSULTANT vs ONE JOB (inspector — shows sub-60 too) ============
    if (action === 'scoreOne') {
      var { ObjectId: SOID } = require('mongodb');
      var scCol = db.collection('consultant_profiles');
      var sjCol = db.collection('jobs');
      var sp = null;
      try { sp = await scCol.findOne(/^[0-9a-f]{24}$/i.test(String(body.consultantId)) ? { _id: new SOID(String(body.consultantId)) } : { sourceId: String(body.consultantId) }); } catch (se) {}
      if (!sp) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Consultant not found' }) };
      var sjq = /^[0-9a-f]{24}$/i.test(String(body.jobId)) ? { $or: [{ _id: new SOID(String(body.jobId)) }, { jobId: String(body.jobId) }] } : { jobId: String(body.jobId) };
      var sj = await sjCol.findOne(sjq, { projection: { jobId: 1, title: 1, company: 1 } });
      if (!sj) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Job not found for id ' + String(body.jobId) }) };
      var sReq = await getReq(sj.jobId || String(body.jobId));
      if (!sReq) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Could not build requirement from the job' }) };
      var sWeights = DEFAULT_WEIGHTS;
      var sGate = applyHardGates(sReq, sp);
      var sCacheKey = 'matchCache.' + sReq.jobId;
      var sCached = sp.matchCache && sp.matchCache[sReq.jobId];
      if (sCached && sCached.v === SCORING_VERSION && !body.force) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ overall: sCached.overall, dimensions: sCached.dimensions || {}, reason: sCached.reason || '', flags: sCached.flags || [], gatePassed: sGate.passed, gateReasons: sGate.reasons, cached: true, stale: !!(sCached.reqHash && sCached.reqHash !== sReq.reqHash), job: { title: sj.title, company: sj.company, jobId: sj.jobId } }) };
      }
      if (!sGate.passed) {
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ overall: 0, dimensions: {}, reason: 'Disqualified: ' + sGate.reasons.join('; '), flags: sGate.flags, gatePassed: false, gateReasons: sGate.reasons, cached: false, job: { title: sj.title, company: sj.company, jobId: sj.jobId } }) };
      }
      try {
        var sRes = await scoreProfilesBatch(sReq, [sp], sWeights);
        var sr0 = sRes && sRes[0];
        if (!sr0) return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Scoring returned nothing — retry' }) };
        var sEntry = { overall: sr0.overall, dimensions: sr0.dimensions, reason: sr0.reason, flags: sGate.flags, scoredAt: new Date(), v: SCORING_VERSION, reqHash: sReq.reqHash };
        try { await scCol.updateOne({ _id: sp._id }, { $set: { [sCacheKey]: sEntry } }); } catch (pe) {}
        // #567/#577: keep the job's candidate list in sync with the fresh score —
        // >=60 joins (or gets its stored score updated); <60 is removed if present.
        var sAdded = false, sRemoved = false, sUpdated = false;
        try {
          var sjFull = await sjCol.findOne({ _id: sj._id }, { projection: { candidateProfiles: 1 } });
          var sHave = (sjFull && sjFull.candidateProfiles || []).some(function (cp) { return cp.sourceId === sp.sourceId; });
          if ((sr0.overall || 0) >= MATCH_THRESHOLD) {
            if (!sHave) { await sjCol.updateOne({ _id: sj._id }, { $push: { candidateProfiles: { sourceId: sp.sourceId, overall: sr0.overall || 0, addedAt: new Date(), addedBy: (authUser ? authUser.email : '') } } }); sAdded = true; }
            else { await sjCol.updateOne({ _id: sj._id, 'candidateProfiles.sourceId': sp.sourceId }, { $set: { 'candidateProfiles.$.overall': sr0.overall || 0, 'candidateProfiles.$.rescoredAt': new Date() } }); sUpdated = true; }
          } else if (sHave) {
            await sjCol.updateOne({ _id: sj._id }, { $pull: { candidateProfiles: { sourceId: sp.sourceId } } });
            sRemoved = true;
          }
        } catch (ae) {}
        return { statusCode: 200, headers: hdrs, body: JSON.stringify({ overall: sr0.overall, dimensions: sr0.dimensions, reason: sr0.reason, flags: sGate.flags, gatePassed: true, cached: false, addedToJob: sAdded, removedFromJob: sRemoved, scoreUpdatedOnJob: sUpdated, job: { title: sj.title, company: sj.company, jobId: sj.jobId } }) };
      } catch (sce) { return { statusCode: 200, headers: hdrs, body: JSON.stringify({ error: 'Scoring failed: ' + sce.message }) }; }
    }
    if (action === 'matchJobs') {
      var consId = body.consultantId || '';
      if (!consId) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'consultantId required' }) };
      var cacheCol = db.collection(CACHE_COLLECTION);

      var consultant = null;
      try { consultant = await cacheCol.findOne({ _id: new (require('mongodb').ObjectId)(consId) }); } catch (e) {}
      if (!consultant) consultant = await cacheCol.findOne({ sourceId: consId });
      if (!consultant) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Consultant not found' }) };

      // Time window (default 7 days per Sunil). Maps period -> days.
      var PERIOD_DAYS = { '1d': 1, '3d': 3, '1w': 7, '2w': 14, '1m': 30 };
      var days = PERIOD_DAYS[body.period] || 7;
      var since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

      var page = parseInt(body.page) || 0;
      var PAGE = 10;
      var EVAL_CAP = body.noScore ? 0 : Math.min(parseInt(body.evalCap) || 50, 3000);   // #491c: noScore returns cached matches only  // #642: ceiling 3000
      var NEED = (page + 1) * PAGE;
      var SCORE_CAP = 4;    // #664b: Sonnet needs ~10 s for 4 jobs; 8 and 16 overran the 22 s window ('operation was aborted')

      var jobsCol = db.collection('jobs');
      // Candidate jobs: in the window, with something to score against. Newest first.
      // #434: currently limited to CONTRACT roles only — that's the staffing business today.
      // Remove the contract clause below to reopen to all job types.
      var jobQuery = {
        $and: [
          { $or: [{ datePosted: { $gte: since } }, { dateScanned: { $gte: since } }] },
          { $or: [{ skills: { $exists: true, $ne: '' } }, { tools: { $exists: true, $ne: '' } }] },
          { $or: [{ jobType: { $regex: 'contract', $options: 'i' } }, { contractDuration: { $exists: true, $nin: [null, ''] } }] }
        ]
      };
      // #628: an India-based consultant is never scored against jobs the classifier marked US-only
      // (clearance, visa-independent, state/federal). Saves scoring credits and keeps the list honest.
      var consOffshore = /india/i.test(String(consultant.country || '') + ' ' + String(consultant.location || '') + ' ' + String(consultant.locationEn || ''));
      if (consOffshore && !body.includeUsOnly) jobQuery.$and.push({ offshoreOk: { $ne: 'no' } });
      // #696: a posting closed to third-party firms (W-2 only, no C2C) cannot be supplied by us for ANY consultant
      if (!body.includeUsOnly) jobQuery.$and.push({ vendorClosed: { $ne: true } });
      var candidateJobs = await jobsCol.find(jobQuery)
        .project({ title: 1, titleClean: 1, company: 1, location: 1, detectedCountry: 1, salary: 1,
          datePosted: 1, dateScanned: 1, skills: 1, certifications: 1, compliance: 1, tools: 1,
          experience: 1, experienceLevel: 1, jobType: 1, remote: 1, contractDuration: 1, applyLink: 1,
          jobUrl: 1, source: 1, matchCacheRev: 1, offshoreOk: 1, workMode: 1 })
        .sort({ datePosted: -1, dateScanned: -1 }).limit(500).toArray();

      // Split into already-scored (cached on the consultant) vs to-score.
      // #491: union both caches — job-side scoring writes matchCache[jobId] on this
      // consultant; without this merge those pairs never appear in Match Jobs and the
      // pair gets re-scored with drift. jobMatchCache wins on conflict (same shape).
      var revCache = Object.assign({}, consultant.matchCache || {}, consultant.jobMatchCache || {});
      // #491b: cache-pinned inclusion — a job already scored for THIS consultant must be
      // listable even if it fails the discovery gates above (missing extracted skills/tools,
      // not contract-classified) or falls beyond the 500-newest cap. Window still applies.
      try {
        var haveIds = {};
        candidateJobs.forEach(function (j) { haveIds[String(j._id)] = 1; if (j.jobId) haveIds[String(j.jobId)] = 1; });
        var missingKeys = Object.keys(revCache).filter(function (k) { return !haveIds[k]; });
        if (missingKeys.length) {
          var OID = require('mongodb').ObjectId;
          var oids = [];
          missingKeys.forEach(function (k) { try { oids.push(new OID(k)); } catch (e) {} });
          var pinned = await jobsCol.find({
            $and: [
              { $or: [{ _id: { $in: oids } }, { jobId: { $in: missingKeys } }] },
              { $or: [{ datePosted: { $gte: since } }, { dateScanned: { $gte: since } }] }
            ].concat(consOffshore && !body.includeUsOnly ? [{ offshoreOk: { $ne: 'no' } }] : []).concat(!body.includeUsOnly ? [{ vendorClosed: { $ne: true } }] : [])   // #628 / #696
          }).project({ title: 1, titleClean: 1, company: 1, location: 1, detectedCountry: 1, salary: 1,
            datePosted: 1, dateScanned: 1, skills: 1, certifications: 1, compliance: 1, tools: 1,
            experience: 1, experienceLevel: 1, jobType: 1, remote: 1, contractDuration: 1, applyLink: 1,
            jobUrl: 1, source: 1, matchCacheRev: 1, offshoreOk: 1, workMode: 1 }).toArray();
          candidateJobs = candidateJobs.concat(pinned);
        }
      } catch (e) { /* pinning is additive; never fail the match */ }
      var preScored = [], toScore = [];
      candidateJobs.forEach(function (j) {
        // #491d: the job popup keys matchCache by the job's source jobId, not Mongo _id —
        // look the pair up under BOTH key forms or job-side scores are never found here.
        var mc = revCache[String(j._id)] || (j.jobId ? revCache[String(j.jobId)] : undefined);
        if (mc && mc.v === SCORING_VERSION) {
          preScored.push({ job: j, overall: mc.overall, dimensions: mc.dimensions, reason: mc.reason,
            locationFit: mc.locationFit || null });
        } else {
          toScore.push(j);
        }
      });

      var evaluated = preScored.length;
      var haveNow = preScored.filter(function (m) { return m.overall >= MATCH_THRESHOLD; }).length;
      var moreToScore = false, scoreError = null, newlyScored = [];

      // #586: an explicit Score-more click (forceScore) overrides the page-full stop — same as #537 on the job side.
      // Without it, once >=10 matches exist every Score-more click was a silent no-op (evaluated stuck, unscoredLeft unchanged).
      if (haveNow >= NEED && !body.forceScore) {
        toScore = [];
      } else if (evaluated >= EVAL_CAP) {
        moreToScore = toScore.length > 0; toScore = [];
      } else if (toScore.length) {
        var budget = Math.min(SCORE_CAP, EVAL_CAP - evaluated);
        if (toScore.length > budget) { moreToScore = true; toScore = toScore.slice(0, budget); }
      }

      if (toScore.length) {
        try {
          var weights = DEFAULT_WEIGHTS;
          newlyScored = await scoreJobsForConsultant(consultant, toScore, weights);
          // cache each result on the consultant
          var setOps = {};
          newlyScored.forEach(function (r) {
            setOps['jobMatchCache.' + String(r.job._id)] = {
              overall: r.overall, dimensions: r.dimensions, reason: r.reason,
              locationFit: r.locationFit, v: SCORING_VERSION, scoredAt: new Date()
            };
          });
          if (Object.keys(setOps).length) {
            try { await cacheCol.updateOne({ _id: consultant._id }, { $set: setOps }); } catch (e) {}
          }
        } catch (e) { scoreError = e.message; }
      }

      var all = preScored.concat(newlyScored)
        .filter(function (m) { return m.overall >= MATCH_THRESHOLD; })
        .sort(function (a, b) { return b.overall - a.overall; });

      var start = page * PAGE;
      var pageItems = all.slice(start, start + PAGE);
      var pageIsFull = all.length >= (page + 1) * PAGE;
      var evaluatedTotal = preScored.length + newlyScored.length;
      var unscoredLeft = candidateJobs.length - evaluatedTotal;
      var keepScoring = moreToScore && (!pageIsFull || !!body.forceScore) && evaluatedTotal < EVAL_CAP && !scoreError;

      // #419: Persist the matches so the list survives closing the popup. We merge into a
      // `matchedJobs` array on the consultant (dedup by jobId, keep the latest score).
      // User deletions are respected via a `matchedJobsRemoved` set — we never re-add a
      // job the user explicitly deleted.
      var removedSet = {};
      (consultant.matchedJobsRemoved || []).forEach(function (id) { removedSet[id] = 1; });
      var existing = {};
      // #696/#697: a saved match is dropped once its job is known to be unworkable for this consultant
      // (closed to third parties; or country-limited while the consultant is offshore)
      var blockedSaved = {};
      if (!body.includeUsOnly && (consultant.matchedJobs || []).length) {
        try {
          var bOID = require('mongodb').ObjectId, bIds = [];
          consultant.matchedJobs.forEach(function (mj) { try { bIds.push(new bOID(String(mj.jobId))); } catch (e) {} });
          var bOr = [{ vendorClosed: true }]; if (consOffshore) bOr.push({ offshoreOk: 'no' });
          (await jobsCol.find({ _id: { $in: bIds }, $or: bOr }).project({ _id: 1 }).toArray()).forEach(function (bj) { blockedSaved[String(bj._id)] = 1; });
        } catch (e) { /* pruning is best-effort */ }
      }
      (consultant.matchedJobs || []).forEach(function (mj) { if (!blockedSaved[mj.jobId]) existing[mj.jobId] = mj; });
      all.forEach(function (m) {
        var jid = String(m.job._id);
        if (removedSet[jid]) return;                 // user deleted this — don't resurrect it
        existing[jid] = {
          jobId: jid,
          title: m.job.title || m.job.titleClean || '',
          company: m.job.company || '',
          location: m.job.location || '',
          country: m.job.detectedCountry || '',
          salary: m.job.salary || '',
          datePosted: m.job.datePosted || m.job.dateScanned || null,
          jobType: m.job.jobType || '',
          contractDuration: m.job.contractDuration || '',
          applyLink: m.job.applyLink || m.job.jobUrl || '',
          source: m.job.source || '',
          skills: m.job.skills || '', tools: m.job.tools || '',   // #587: technology column / export
          remote: m.job.remote || '', workMode: m.job.workMode || '',   // #669: Remote column
          overall: m.overall, reason: m.reason,
          locationFit: m.locationFit,
          matchedAt: new Date()
        };
      });
      var mergedList = Object.keys(existing).map(function (k) { return existing[k]; })
        .sort(function (a, b) { return b.overall - a.overall; });
      try { await cacheCol.updateOne({ _id: consultant._id }, { $set: { matchedJobs: mergedList } }); } catch (e) {}

      // #447: two-sided persistence — a consultant matched to a job should also appear in
      // that JOB's Matched Candidates. Same lean entry shape as addCandidates; guarded so
      // we never duplicate and never resurrect a candidate the user removed from the job.
      try {
        var wbSid = consultant.sourceId;
        if (!wbSid) {
          // manual consultants have no sourceId — assign one so candidate hydration works
          wbSid = String(consultant._id);
          await cacheCol.updateOne({ _id: consultant._id }, { $set: { sourceId: wbSid } });
          consultant.sourceId = wbSid;
        }
        var wbOps = all.map(function (m) {
          return { updateOne: {
            filter: { _id: m.job._id,
              candidatesRemoved: { $ne: wbSid },
              'candidateProfiles.sourceId': { $ne: wbSid } },
            update: { $push: { candidateProfiles: {
              sourceId: wbSid, overall: m.overall, addedAt: new Date(),
              addedBy: authUser ? authUser.email : '', via: 'matchJobs'
            } } }
          } };
        });
        if (wbOps.length) await jobsCol.bulkWrite(wbOps, { ordered: false });
      } catch (e) { /* write-back is best-effort; the consultant-side list is authoritative */ }

      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        matches: pageItems.map(function (m) {
          return {
            jobId: String(m.job._id),
            title: m.job.title || m.job.titleClean || '',
            company: m.job.company || '',
            location: m.job.location || '',
            country: m.job.detectedCountry || '',
            salary: m.job.salary || '',
            datePosted: m.job.datePosted || m.job.dateScanned || null,
            jobType: m.job.jobType || '',
            contractDuration: m.job.contractDuration || '',
            applyLink: m.job.applyLink || m.job.jobUrl || '',
            source: m.job.source || '',
            skills: m.job.skills || '', tools: m.job.tools || '',   // #587
            overall: m.overall, dimensions: m.dimensions, reason: m.reason,
            locationFit: m.locationFit
          };
        }),
        page: page, hasMore: all.length > start + PAGE,
        totalMatches: all.length, evaluated: evaluatedTotal,
        // #649: full saved list (this run merged with earlier runs) so the popup can show old + new without reopening
        savedMatches: (typeof mergedList !== 'undefined' ? mergedList : []), savedTotal: (typeof mergedList !== 'undefined' ? mergedList.length : 0),
        jobsInWindow: candidateJobs.length, unscoredLeft: unscoredLeft > 0 ? unscoredLeft : 0,
        period: body.period || '1w', days: days,
        moreToScore: keepScoring,
        canScoreMore: (unscoredLeft > 0) && !keepScoring,
        scoreError: scoreError,
        consultantCountry: profileCountry(consultant)
      }) };
    }

    // ---- #419: listMatchedJobs — return the saved matched-jobs list (NO scoring, free) ----
    if (action === 'listMatchedJobs') {
      var lcId = body.consultantId || '';
      if (!lcId) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'consultantId required' }) };
      var lcCol = db.collection(CACHE_COLLECTION);
      var lcCons = null;
      try { lcCons = await lcCol.findOne({ _id: new (require('mongodb').ObjectId)(lcId) }); } catch (e) {}
      if (!lcCons) lcCons = await lcCol.findOne({ sourceId: lcId });
      if (!lcCons) return { statusCode: 404, headers: hdrs, body: JSON.stringify({ error: 'Consultant not found' }) };
      var saved = (lcCons.matchedJobs || []);
      // #696/#697: hide pairs whose job is unworkable for this consultant - closed to third-party firms for anyone,
      // country-limited when the consultant is offshore. Looked up live so a re-checked job takes effect at once.
      var lcBlocked = {};
      try {
        var lcOffshore = /india/i.test(String(lcCons.country || '') + ' ' + String(lcCons.location || '') + ' ' + String(lcCons.locationEn || ''));
        var lcAllKeys = saved.map(function (m) { return String(m.jobId || ''); }).concat(Object.keys(lcCons.matchCache || {}), Object.keys(lcCons.jobMatchCache || {})).filter(Boolean);
        if (lcAllKeys.length) {
          var BOID = require('mongodb').ObjectId, lcAllOids = [];
          lcAllKeys.forEach(function (k) { try { lcAllOids.push(new BOID(k)); } catch (e) {} });
          var lcBOr = [{ vendorClosed: true }]; if (lcOffshore) lcBOr.push({ offshoreOk: 'no' });
          (await db.collection('jobs').find({ $and: [{ $or: [{ _id: { $in: lcAllOids } }, { jobId: { $in: lcAllKeys } }] }, { $or: lcBOr }] }).project({ _id: 1, jobId: 1 }).toArray())
            .forEach(function (bj) { lcBlocked[String(bj._id)] = 1; if (bj.jobId) lcBlocked[String(bj.jobId)] = 1; });
        }
      } catch (e) { /* best-effort */ }
      saved = saved.filter(function (m) { return !lcBlocked[String(m.jobId || '')]; });
      // #491e: surface job-side scores too — matchCached writes matchCache[jobId] on this
      // consultant but never touches the saved matchedJobs list, so pairs visible in a job's
      // Matched Candidates were invisible here. Merge cache entries (both cache fields, both
      // key forms), respect deletions and the >=60 display rule, and enrich from the jobs
      // collection so rows render with title/company/date like saved entries.
      var lcDbg = { cacheKeys: 0, eligible: 0, jobsFetched: 0, merged: 0, skippedLow: 0, skippedRemoved: 0, skippedHave: 0, err: '' };
      try {
        var lcRemoved = {}; (lcCons.matchedJobsRemoved || []).forEach(function (id) { lcRemoved[String(id)] = 1; });
        var lcHave = {}; saved.forEach(function (m) { if (m.jobId) lcHave[String(m.jobId)] = 1; });
        var lcCache = Object.assign({}, lcCons.matchCache || {}, lcCons.jobMatchCache || {});
        lcDbg.cacheKeys = Object.keys(lcCache).length;
        var lcKeys = Object.keys(lcCache).filter(function (k) {
          var e = lcCache[k];
          if (!e) return false;
          if (!(e.overall >= MATCH_THRESHOLD)) { lcDbg.skippedLow++; return false; }   // #671: single source of truth for the threshold
          if (lcRemoved[k]) { lcDbg.skippedRemoved++; return false; }
          if (lcBlocked[k]) return false;   // #696/#697
          if (lcHave[k]) { lcDbg.skippedHave++; return false; }
          return true;
        });
        lcDbg.eligible = lcKeys.length;
        if (lcKeys.length) {
          var LOID = require('mongodb').ObjectId, lcOids = [];
          lcKeys.forEach(function (k) { try { lcOids.push(new LOID(k)); } catch (e) {} });
          var lcJobs = await db.collection('jobs').find({
            $or: [{ _id: { $in: lcOids } }, { jobId: { $in: lcKeys } }]
          }).project({ title: 1, titleClean: 1, company: 1, location: 1, datePosted: 1, contractDuration: 1, jobId: 1, applyLink: 1, jobUrl: 1, skills: 1, tools: 1 }).toArray();
          lcDbg.jobsFetched = lcJobs.length;
          lcJobs.forEach(function (j) {
            var e = lcCache[String(j._id)] || (j.jobId ? lcCache[String(j.jobId)] : null);
            if (!e) return;
            var jid = String(j.jobId || j._id);
            if (lcHave[jid]) return;
            saved.push({ jobId: jid, title: j.titleClean || j.title || '', company: j.company || '',
              location: j.location || '', datePosted: j.datePosted || null, duration: j.contractDuration || '',
              applyLink: j.applyLink || j.jobUrl || '', skills: j.skills || '', tools: j.tools || '',
              overall: e.overall, dimensions: e.dimensions, reason: e.reason, fromJobSide: true });
            lcHave[jid] = 1; lcDbg.merged++;
          });
        }
      } catch (e) { lcDbg.err = String(e && e.message || e); }
      // #587: backfill skills/tools for rows saved before the technology column existed (one query, best-effort)
      try {
        var bfKeys = saved.filter(function (m) { return m.jobId && m.skills === undefined; }).map(function (m) { return String(m.jobId); });
        if (bfKeys.length) {
          var BOID = require('mongodb').ObjectId, bfOids = [];
          bfKeys.forEach(function (k) { try { bfOids.push(new BOID(k)); } catch (e) {} });
          var bfJobs = await db.collection('jobs').find({ $or: [{ _id: { $in: bfOids } }, { jobId: { $in: bfKeys } }] })
            .project({ jobId: 1, skills: 1, tools: 1 }).toArray();
          var bfMap = {};
          bfJobs.forEach(function (j) { bfMap[String(j._id)] = j; if (j.jobId) bfMap[String(j.jobId)] = j; });
          saved.forEach(function (m) { var j = bfMap[String(m.jobId)]; if (j) { m.skills = j.skills || ''; m.tools = j.tools || ''; } });
        }
      } catch (e) { /* column stays blank for those rows */ }
      saved.sort(function (a, b) { return b.overall - a.overall; });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        matches: saved, totalMatches: saved.length, consultantCountry: profileCountry(lcCons), saved: true, mergeDebug: lcDbg
      }) };
    }

    // ---- #419: deleteMatchedJob — remove one saved match and remember not to re-add it ----
    if (action === 'deleteMatchedJob') {
      var dcId = body.consultantId || '';
      var dJobId = body.jobId || '';
      if (!dcId || !dJobId) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'consultantId and jobId required' }) };
      var dcCol = db.collection(CACHE_COLLECTION);
      var dFilter = null;
      try { dFilter = { _id: new (require('mongodb').ObjectId)(dcId) }; } catch (e) { dFilter = { sourceId: dcId }; }
      // pull from matchedJobs, add to the removed set so future scoring won't resurrect it
      await dcCol.updateOne(dFilter, {
        $pull: { matchedJobs: { jobId: dJobId } },
        $addToSet: { matchedJobsRemoved: dJobId }
      });
      // #447: mirror the deletion on the job side — but ONLY entries added via matchJobs;
      // candidates added manually through Match Profiles are left untouched.
      try {
        var dCons = await dcCol.findOne(dFilter);
        var dSid = dCons && dCons.sourceId;
        if (dSid) {
          var dOID = require('mongodb').ObjectId;
          var dJFilter; try { dJFilter = { _id: new dOID(dJobId) }; } catch (e) { dJFilter = { jobId: dJobId }; }
          await db.collection('jobs').updateOne(dJFilter,
            { $pull: { candidateProfiles: { sourceId: dSid, via: 'matchJobs' } } });
        }
      } catch (e) { /* best-effort sync */ }
      var dcCons = await dcCol.findOne(dFilter);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({
        removed: true, remaining: (dcCons && dcCons.matchedJobs ? dcCons.matchedJobs.length : 0)
      }) };
    }

    // ---- ACTION: getSourcing / setSourcing (keyword variants + per-variant fetch limits) ----
    if (action === 'getSourcing') {
      var sc = await getSourcingConfig(db);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ variants: sc.variants, defaults: DEFAULT_SOURCING.variants }) };
    }
    if (action === 'setSourcing') {
      if (!Array.isArray(body.variants) || !body.variants.length) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'variants array required' }) };
      var clean = body.variants
        .filter(function (v) { return v && v.suffix; })
        .map(function (v) { return { suffix: String(v.suffix).trim(), limit: Math.max(1, parseInt(v.limit) || 10) }; });
      if (!clean.length) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'No valid variants' }) };
      await db.collection('settings').updateOne({ _id: 'match_sourcing' }, { $set: { variants: clean, updatedAt: new Date() } }, { upsert: true });
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: true, variants: clean }) };
    }

    // ---- ACTION: getMatchConfig / setMatchConfig (#689 proposable-match threshold) ----
    if (action === 'getMatchConfig') {
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ threshold: MATCH_THRESHOLD, defaultThreshold: DEFAULT_MATCH_THRESHOLD, min: MATCH_THRESHOLD_MIN, max: MATCH_THRESHOLD_MAX, onsiteCrossCountryTier: LOC_PENALTY.onsite.otherCountry, canEdit: /^(super_admin|admin)$/.test(String(authUser.role || '')) }) };
    }
    if (action === 'setMatchConfig') {
      if (!/^(super_admin|admin)$/.test(String(authUser.role || ''))) return { statusCode: 403, headers: hdrs, body: JSON.stringify({ error: 'Admin role or above required' }) };
      var newThr = Number(body.threshold);
      if (!isFinite(newThr) || Math.round(newThr) !== newThr || newThr < MATCH_THRESHOLD_MIN || newThr > MATCH_THRESHOLD_MAX) return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Threshold must be a whole number between ' + MATCH_THRESHOLD_MIN + ' and ' + MATCH_THRESHOLD_MAX }) };
      await db.collection('settings').updateOne({ _id: 'match_config' }, { $set: { threshold: newThr, updatedAt: new Date(), updatedBy: authUser.email } }, { upsert: true });
      await loadMatchConfig(db, true);
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ saved: true, threshold: MATCH_THRESHOLD }) };
    }

    // ---- ACTION: getWeights / setWeights (super admin later) ----
    if (action === 'getWeights') {
      return { statusCode: 200, headers: hdrs, body: JSON.stringify({ weights: DEFAULT_WEIGHTS }) };
    }

    return { statusCode: 400, headers: hdrs, body: JSON.stringify({ error: 'Unknown action: ' + action }) };
  } catch (e) {
    return { statusCode: 500, headers: hdrs, body: JSON.stringify({ error: e.message }) };
  }
};

function formatMatch(m) {
  return {
    sourceId: m.profile.sourceId,
    managed: !!m.profile.managed,
    // #461: availability signals — the UI flags people you cannot place right now
    availability: m.profile.availability || '',
    pipelineStatus: m.profile.pipelineStatus || '',
    engagementType: m.profile.engagementType || '',
    name: m.profile.name,
    headline: m.profile.headline,
    location: m.profile.location,
    linkedinUrl: m.profile.linkedinUrl,
    currentRole: m.profile.currentRole,
    currentRoleEn: m.profile.currentRoleEn || '', headlineEn: m.profile.headlineEn || '', locationEn: m.profile.locationEn || '',   // #595b
    _id: m.profile._id ? String(m.profile._id) : (m.profile.id || ''),
    currentCompany: m.profile.currentCompany,
    yearsExperience: m.profile.yearsExperience,
    skills: (m.profile.skills || []).slice(0, 15),
    certifications: m.profile.certifications || [],
    overall: m.overall,
    locationFit: m.locationFit || null,
    dimensions: m.dimensions,
    reason: m.reason,
    flags: m.flags || [],
    contractorLikely: m.profile.contractorSignal ? m.profile.contractorSignal.likely : false,
    source: m.profile.source
  };
}
