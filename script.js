/* #####################################################
   R-SPHERE - JAVASCRIPT YOTE (FAILI MOJA LA JS)

   RAMANI YA FAILI (TAFUTA KICHWA KWA CTRL+F "HII NI"):
   HII NI AKAUNTI            - KUTENGENEZA AKAUNTI, KUINGIA, KUTOKA
   HII NI VIFAA VYA PAMOJA   - FUNCTION NDOGO ZINAZOTUMIKA KILA MAHALI
   HII NI MANDHARI           - PICHA HALISI YA SAVANNA, MITI, NYASI NA NDEGE WANAOPIGA MABAWA
   HII NI DATA YA MFUMO      - MIPANGILIO, MENU, MEZA NA ODA (ZINAHIFADHIWA KWA KILA AKAUNTI)
   HII NI ROUTER             - KUBADILISHA KATI YA KURASA
   HII NI LOGIN PAGE
   HII NI SIGNUP PAGE
   HII NI DASHBOARD
   HII NI TABLES             - RAMANI YA MEZA, DRAWER NA ODA ZA TAKEAWAY
   HII NI TICKET             - KUCHUKUA ODA, KUTUMA JIKONI, KULIPIA
   HII NI KITCHEN            - ODA ZINAZOPIKWA
   HII NI ORDER RECORD       - HISTORIA YA ODA NA VICHUJIO VYA WAKATI WOWOTE
   HII NI REPORT             - PRODUCTS REPORT (TOP CATEGORIES, PRODUCTS, ADD-ON, MODIFIER)
   HII NI STORE INFO         - TAARIFA ZA DUKA, SAA ZA BIASHARA NA USAJILI
   HII NI SETTINGS           - MTI WA MANENO (BIASHARA, STORE INFO, PAYMENT, MENU, SECURITY, ACCOUNT)
   HII NI KUANZISHA          - MWISHO WA FAILI: KUWASHA KILA KITU

   NB: AKAUNTI NA MEZA ZINAHIFADHIWA KWENYE BROWSER HII TU (localStorage).
   HII NI YA MAJARIBIO. MFUMO HALISI UNAHITAJI SERVER NA DATABASE.
   ##################################################### */


/* =====================================================
   HII NI AKAUNTI (KUTENGENEZA, KUINGIA, KUTOKA)
   USALAMA: password haihifadhiwi wazi. Inachanganywa na "chumvi" (salt)
   ya kipekee kisha inafichwa kwa PBKDF2. Mtu akikosea password mara 5
   anazuiwa dakika 1. Kila tukio la akaunti linaandikwa kwenye logi.
   ===================================================== */

const ACCOUNTS_KEY = 'rsphere-accounts';
const SESSION_KEY = 'rsphere-session';
const MAX_FAILED_LOGINS = 5;     // makosa ya password yanayoruhusiwa kabla ya kuzuiwa
const LOCK_SECONDS = 60;         // muda wa kuzuiwa (sekunde)

// ---------- MAJUKUMU (ROLES) NA RUHUSA ----------
// Kila ruhusa ni kitu ambacho mfanyakazi anaweza au hawezi kufanya. Owner (boss) ana zote.
const PERMISSIONS = {
  order: 'Take orders and manage tables',
  kitchen: 'Use the kitchen screen',
  pay: 'Take payments',
  discount: 'Give discounts',
  void: 'Void items, cancel and refund orders',
  records: 'See Order Record',
  report: 'See Reports',
  settings: 'Change settings (business, store, payment, menu)',
  security: 'See security (activity log, backup, recovery)',
  staff: 'Manage staff accounts'
};

// Majukumu ya kawaida na ruhusa zake za mwanzo (owner anaweza kubadilisha kwa kila mfanyakazi)
const ROLE_TEMPLATES = {
  owner: { name: 'Owner', permissions: Object.keys(PERMISSIONS) },
  manager: { name: 'Manager', permissions: ['order', 'kitchen', 'pay', 'discount', 'void', 'records', 'report', 'settings'] },
  cashier: { name: 'Cashier', permissions: ['order', 'kitchen', 'pay', 'records'] },
  waiter: { name: 'Waiter', permissions: ['order', 'kitchen'] },
  kitchen: { name: 'Kitchen staff', permissions: ['kitchen'] },
  accountant: { name: 'Accountant', permissions: ['records', 'report'] },
  custom: { name: 'Staff', permissions: ['order', 'kitchen', 'pay', 'records'] }   // jina analoandika mwenyewe
};

// Chaguo zinazoonekana kwenye fomu ya signup
const ROLE_OPTIONS = [
  ['owner', 'Owner / Boss (create a new business)'], ['manager', 'Manager'], ['cashier', 'Cashier'], ['waiter', 'Waiter'],
  ['kitchen', 'Kitchen staff'], ['accountant', 'Accountant'], ['custom', 'Other (I will type my role)']
];

let currentAccount = null;   // akaunti ya aliyeingia (inasasishwa kila ukurasa unapobadilika)
let currentUser = '';        // email ya aliyeingia (inatumika kwenye logi na oda)

// Akaunti za zamani (zilizotengenezwa kabla ya majukumu) zinakuwa Owner wa biashara yao
function normalizeAccount(account) {
  account.role = ROLE_TEMPLATES[account.role] ? account.role : 'owner';
  account.businessEmail = account.businessEmail || account.email;
  account.status = account.status || 'active';
  account.permissions = account.role === 'owner' ? Object.keys(PERMISSIONS) : (account.permissions || ROLE_TEMPLATES[account.role].permissions.slice());
  account.roleName = account.roleName || ROLE_TEMPLATES[account.role].name;
  return account;
}

// Soma akaunti zote (orodha tupu kama hakuna)
function getAccounts() {
  try {
    return (JSON.parse(localStorage.getItem(ACCOUNTS_KEY)) || []).map(normalizeAccount);
  } catch (error) {
    return [];
  }
}

// Jina la jukumu linaloonekana (mfano "Cashier")
function roleLabel(account) {
  return account.role === 'custom' ? account.roleName : ROLE_TEMPLATES[account.role].name;
}

// Je, aliyeingia ana ruhusa hii? (Owner ana zote)
function can(permission) {
  return !!currentAccount && (currentAccount.role === 'owner' || currentAccount.permissions.indexOf(permission) !== -1);
}

// Hifadhi orodha ya akaunti
function saveAccounts(accounts) {
  localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(accounts));
}

// SHA-256 ya haraka: inatumika kwa logi isiyoweza kubadilishwa kimya kimya na alama ya ushahidi
function sha256(text) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  let hash = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

  const bytes = Array.from(new TextEncoder().encode(text));
  const bitLength = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) {
    bytes.push(0);
  }
  for (let i = 7; i >= 0; i--) {
    bytes.push(i >= 4 ? 0 : (bitLength >>> (i * 8)) & 0xff);
  }

  const rotate = function (value, amount) { return (value >>> amount) | (value << (32 - amount)); };

  for (let offset = 0; offset < bytes.length; offset += 64) {
    const w = new Array(64);
    for (let i = 0; i < 16; i++) {
      w[i] = (bytes[offset + 4 * i] << 24) | (bytes[offset + 4 * i + 1] << 16) |
             (bytes[offset + 4 * i + 2] << 8) | bytes[offset + 4 * i + 3];
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotate(w[i - 15], 7) ^ rotate(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotate(w[i - 2], 17) ^ rotate(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    let a = hash[0], b = hash[1], c = hash[2], d = hash[3], e = hash[4], f = hash[5], g = hash[6], h = hash[7];
    for (let i = 0; i < 64; i++) {
      const s1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
      const choice = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + choice + K[i] + w[i]) | 0;
      const s0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + majority) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0; d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    hash = [(hash[0] + a) | 0, (hash[1] + b) | 0, (hash[2] + c) | 0, (hash[3] + d) | 0,
            (hash[4] + e) | 0, (hash[5] + f) | 0, (hash[6] + g) | 0, (hash[7] + h) | 0];
  }
  return hash.map(function (part) { return (part >>> 0).toString(16).padStart(8, '0'); }).join('');
}

// Chumvi (salt) ya kipekee kwa kila akaunti
function randomSalt() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}

// Ficha password kwa PBKDF2 + salt (inachelewesha mtu anayejaribu kubahatisha password)
async function hashPassword(text, salt) {
  if (window.crypto && window.crypto.subtle) {
    const encoder = new TextEncoder();
    const material = await crypto.subtle.importKey('raw', encoder.encode(text), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: encoder.encode(salt), iterations: 100000, hash: 'SHA-256' }, material, 256);
    return Array.from(new Uint8Array(bits)).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
  }
  return sha256(salt + text);   // browser haina crypto: njia mbadala
}

// ---------- KUZUIA KUBAHATISHA PASSWORD ----------

// Sekunde zilizobaki za kuzuiwa (0 = hajazuiwa)
function lockSecondsLeft(email) {
  try {
    const lock = JSON.parse(localStorage.getItem('rsphere-lock:' + email));
    if (lock && lock.until > Date.now()) {
      return Math.ceil((lock.until - Date.now()) / 1000);
    }
  } catch (error) {
    // hakuna kizuizi
  }
  return 0;
}

// Andika kosa la password; likifika kikomo, zuia akaunti kwa muda
function recordFailure(email) {
  let lock = { fails: 0, until: 0 };
  try {
    lock = JSON.parse(localStorage.getItem('rsphere-lock:' + email)) || lock;
  } catch (error) {
    // anza upya
  }
  lock.fails++;
  if (lock.fails >= MAX_FAILED_LOGINS) {
    lock.fails = 0;
    lock.until = Date.now() + LOCK_SECONDS * 1000;
  }
  localStorage.setItem('rsphere-lock:' + email, JSON.stringify(lock));
}

function clearFailures(email) {
  localStorage.removeItem('rsphere-lock:' + email);
}

// ---------- KUTENGENEZA NA KUINGIA ----------

// Tengeneza akaunti mpya.
// Owner: anatengeneza biashara mpya na kuingia moja kwa moja.
// Mfanyakazi: anajiunga na biashara ya owner (kwa email yake) na anasubiri idhini, isipokuwa owner mwenyewe ndiye anayemwongeza (autoApprove).
async function registerAccount(options) {
  const email = options.email.trim().toLowerCase();
  const accounts = getAccounts();

  // Email isitumike mara mbili
  if (accounts.some(function (a) { return a.email === email; })) {
    return { ok: false, message: 'This email is already registered.' };
  }

  const isOwner = options.role === 'owner';
  let businessEmail = email;
  let status = 'active';
  if (!isOwner) {
    const ownerEmail = (options.ownerEmail || '').trim().toLowerCase();
    const owner = accounts.find(function (a) { return a.email === ownerEmail && a.role === 'owner'; });
    if (!owner) {
      return { ok: false, message: 'No business found with that owner email.' };
    }
    businessEmail = owner.email;
    status = options.autoApprove ? 'active' : 'pending';
  }

  const salt = randomSalt();
  const template = ROLE_TEMPLATES[options.role];
  accounts.push({
    email: email,
    companyName: isOwner ? options.companyName.trim() : '',
    role: options.role,
    roleName: options.role === 'custom' ? (options.roleName || 'Staff').trim() : template.name,
    businessEmail: businessEmail,
    status: status,
    permissions: template.permissions.slice(),
    salt: salt,
    passwordHash: await hashPassword(options.password, salt),
    createdAt: Date.now()
  });
  saveAccounts(accounts);

  if (isOwner) {
    localStorage.setItem(SESSION_KEY, email);
    logAction('security', 'Account created', 'Owner', email);
    return { ok: true };
  }
  logAction('security', status === 'pending' ? 'Staff account requested' : 'Staff account added',
            (options.role === 'custom' ? options.roleName : template.name) + ', ' + email, options.autoApprove ? currentUser : email);
  return { ok: true, pending: status === 'pending' };
}

// Hakiki email + password, kisha mwingize
async function loginAccount(email, password) {
  email = email.trim().toLowerCase();

  // Akiwa amezuiwa, usimruhusu hata kujaribu
  const wait = lockSecondsLeft(email);
  if (wait > 0) {
    return { ok: false, message: 'Too many attempts. Try again in ' + wait + ' seconds.' };
  }

  const accounts = getAccounts();
  const account = accounts.find(function (a) { return a.email === email; });
  const valid = account ? (await hashPassword(password, account.salt)) === account.passwordHash : false;

  if (!valid) {
    recordFailure(email);
    if (account) {
      logAction('security', 'Login failed', '', email);
      if (lockSecondsLeft(email) > 0) {
        logAction('security', 'Account locked for ' + LOCK_SECONDS + ' seconds', 'too many wrong passwords', email);
      }
    }
    return { ok: false, message: 'Wrong email or password.' };   // ujumbe uleule: usimwambie kama email ipo
  }

  // Password sahihi: angalia kama akaunti imeidhinishwa na haijazimwa na owner
  const owner = accounts.find(function (a) { return a.email === account.businessEmail; });
  if (account.status === 'pending') {
    return { ok: false, message: 'Your account is waiting for approval by the owner.' };
  }
  if (account.status !== 'active' || !owner || owner.status !== 'active') {
    logAction('security', 'Login blocked', 'account disabled', email);
    return { ok: false, message: 'This account is disabled. Please contact the owner.' };
  }

  clearFailures(email);
  localStorage.setItem(SESSION_KEY, email);
  logAction('security', 'Login', '', email);
  return { ok: true };
}

// Thibitisha password ya akaunti (kwa vitendo vizito)
async function verifyPassword(email, password) {
  const account = getAccounts().find(function (a) { return a.email === email; });
  return !!account && (await hashPassword(password, account.salt)) === account.passwordHash;
}

// Badilisha password ya akaunti (mwenyewe au owner kwa mfanyakazi)
async function setAccountPassword(email, newPassword) {
  const accounts = getAccounts();
  const account = accounts.find(function (a) { return a.email === email; });
  account.salt = randomSalt();
  account.passwordHash = await hashPassword(newPassword, account.salt);
  saveAccounts(accounts);
}

// Pata akaunti ya aliyeingia sasa (null kama hajaingia, amezimwa au biashara ya owner imezimwa)
function getCurrentAccount() {
  const email = localStorage.getItem(SESSION_KEY);
  const accounts = getAccounts();
  const user = accounts.find(function (a) { return a.email === email; });
  if (!user || user.status !== 'active') {
    return null;
  }
  const owner = accounts.find(function (a) { return a.email === user.businessEmail; });
  if (!owner || owner.status !== 'active') {
    return null;
  }
  return Object.assign({}, user, { companyName: owner.companyName });   // mfanyakazi anapata jina la kampuni ya owner
}

// Toka: andika kwenye logi, futa session kisha rudi kwenye login
function logout() {
  logAction('security', 'Logout');
  localStorage.removeItem(SESSION_KEY);
  appData = null;          // futa data ya biashara kwenye kumbukumbu
  appEmail = '';
  currentAccount = null;
  currentUser = '';
  currentOrderId = null;
  window.location.hash = '#login';
  route();
}


/* =====================================================
   HII NI VIFAA VYA PAMOJA
   ===================================================== */

// Tengeneza kipengele cha HTML chenye class na maandishi
function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) {
    element.className = className;
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

// Onyesha ujumbe (kosa) kwenye kipengele chenye id uliyotoa
function showMessage(id, text) {
  document.getElementById(id).textContent = text;
}


// Pakua faili la maandishi (backup, ushahidi)
function downloadFile(filename, text, type) {
  const blob = new Blob([text], { type: type || 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
}

// Tarehe ya leo kwa jina la faili (mfano 2026-12-01)
function dateStamp() {
  return new Date().toISOString().slice(0, 10);
}

// Tarehe na saa ya kusoma kwa urahisi
function formatTime(time) {
  return new Date(time).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}


/* =====================================================
   HII NI MANDHARI (JUA LINALOZAMA KWENYE SAVANNA)
   Inachora ndani ya <div id="scene">
   ===================================================== */

// Namba za random zinazojirudia sawa kila mara (miti isibadilike kila ukurasa unapofunguka)
function seededRandom(seed) {
  let value = seed;
  return function () {
    value = (value * 16807) % 2147483647;
    return (value - 1) / 2147483646;
  };
}

// Mti wa mkaratusi (acacia): shina linagawanyika kuwa matawi, kila tawi linagawanyika tena,
// na juu kuna majani bapa kama mwavuli. Kila mti (seed) una umbo lake tofauti.
function acaciaTree(seed, x, y, scale) {
  const random = seededRandom(seed);
  let branches = '';
  let leaves = '';

  // Tawi moja: linachorwa, kisha linagawanyika kuwa matawi madogo (depth = viwango vilivyobaki)
  function grow(startX, startY, angle, length, width, depth) {
    const endX = startX + Math.sin(angle) * length;
    const endY = startY - Math.cos(angle) * length;
    branches += '<path d="M' + startX.toFixed(1) + ' ' + startY.toFixed(1) + ' L' + endX.toFixed(1) + ' ' +
                endY.toFixed(1) + '" stroke-width="' + Math.max(width, 1.4).toFixed(1) + '"/>';

    if (depth <= 1) {
      // Mwisho wa tawi: kundi la majani madogo bapa
      for (let i = 0; i < 4; i++) {
        const cx = endX + (random() - 0.5) * 34;
        const cy = endY + (random() - 0.5) * 9 - 3;
        leaves += '<ellipse cx="' + cx.toFixed(1) + '" cy="' + cy.toFixed(1) + '" rx="' +
                  (11 + random() * 14).toFixed(1) + '" ry="' + (4 + random() * 4.5).toFixed(1) + '"/>';
      }
      return;
    }

    const count = depth > 4 ? 2 : (random() > 0.5 ? 3 : 2);
    for (let i = 0; i < count; i++) {
      const direction = (i % 2 === 0) ? -1 : 1;
      let newAngle = angle + direction * (0.3 + random() * 0.6);
      newAngle = Math.max(-1.35, Math.min(1.35, newAngle));   // matawi yasielekee chini sana (umbo bapa)
      grow(endX, endY, newAngle, length * (0.68 + random() * 0.12), width * 0.66, depth - 1);
    }
  }

  grow(0, 0, (random() - 0.5) * 0.15, 105, 13, 6);

  return '<g transform="translate(' + x + ' ' + y + ') scale(' + scale + ')">' +
    '<g fill="none" stroke="black" stroke-linecap="round">' + branches + '</g>' +
    '<g fill="black">' + leaves + '</g></g>';
}

// Nyasi nyingi ndogo mbele ya ardhi
function grassBlades(seed) {
  const random = seededRandom(seed);
  let path = '';
  for (let x = 0; x < 1600; x += 6) {
    const px = x + random() * 6;
    const height = 14 + random() * 34;
    const lean = (random() - 0.5) * 16;
    path += 'M' + px.toFixed(1) + ' 548 Q' + (px + lean * 0.4).toFixed(1) + ' ' + (548 - height * 0.6).toFixed(1) +
            ' ' + (px + lean).toFixed(1) + ' ' + (548 - height).toFixed(1) +
            ' Q' + (px + lean * 0.4 + 3).toFixed(1) + ' ' + (548 - height * 0.55).toFixed(1) +
            ' ' + (px + 3.5).toFixed(1) + ' 548 Z';
  }
  return '<path fill="black" d="' + path + '"/>';
}

// Umbo la ndege anayeruka kuelekea kulia: bawa (lenye manyoya mwishoni) na mwili (mkia, kiwiliwili, kichwa, domo)
const BIRD_WING = 'M42 31 C41 22 43 10 49 -3 C49 2 50 4 52 6 C51 8 51.5 9.5 53 11 C52 14 52 16 53.5 18 C52.5 22 52 26 54 31 Z';
const BIRD_BODY = 'M44 32.5 L12 29 L14 33 L12 37 L44 36 Z ' +
                  'M32 32 C38 29 48 28.5 58 30 C64 30.5 67 31 69.5 32 C67 34.5 62 36.5 54 37.2 C46 38 38 37 32 35 Z ' +
                  'M66 30.5 C68 28.5 71.5 28.5 73 30.5 L80 32 L73 33.2 C71 34.5 68 34 66 33 Z';

// Ndege mmoja anayepiga mabawa. Chaguzi: size, top, speed, delay, flap, flapDelay, dx, dy
function birdSvg(options) {
  return '<svg class="bird" viewBox="0 -10 100 64" style="--size:' + options.size + 'px;--top:' + options.top +
    '%;--speed:' + options.speed + 's;--delay:' + options.delay + 's;--flap:' + options.flap +
    's;--flap-delay:' + (options.flapDelay || 0) + 's;--dx:' + (options.dx || 0) + 'px;--dy:' + (options.dy || 0) + 'px">' +
    '<g class="bird-bob">' +
      '<path class="bird-wing bird-wing-far" d="' + BIRD_WING + '"/>' +
      '<path class="bird-body" d="' + BIRD_BODY + '"/>' +
      '<path class="bird-wing" d="' + BIRD_WING + '"/>' +
    '</g></svg>';
}

function drawScene() {
  const scene = document.getElementById('scene');

  // Nyota 46 zenye nafasi, ukubwa na muda wa kumulika tofauti (zinaonekana jioni na usiku tu)
  let html = '<div class="scene-stars">';
  for (let i = 0; i < 46; i++) {
    const left = Math.random() * 100;
    const top = Math.random() * 48;          // nyota ziwe nusu ya juu ya anga tu
    const size = 1 + Math.random() * 2.5;
    const delay = Math.random() * 4;
    html += '<i class="star" style="left:' + left + '%;top:' + top + '%;width:' + size +
            'px;height:' + size + 'px;animation-delay:' + delay + 's"></i>';
  }

  html += '</div>';

  // MANDHARI ILIYOCHORWA: milima, miti ya mkaratusi na nyasi.
  // Inaonekana tu picha halisi ikishindwa kupakia (picha inaifunika).
  html += '<svg class="scene-hills" viewBox="0 0 1600 600" preserveAspectRatio="xMidYMax slice">' +
    '<path fill="darkslateblue" fill-opacity="0.55" d="M0 380 C200 300 380 330 560 360 C760 395 900 300 1120 320 C1320 338 1460 380 1600 340 V600 H0 Z"/>' +
    '<path fill="black" fill-opacity="0.55" d="M0 450 C260 400 420 470 700 440 C980 410 1180 470 1600 430 V600 H0 Z"/>' +
    acaciaTree(7, 760, 442, 0.34) +        // mti mdogo wa mbali
    '<path fill="black" d="M0 520 C300 490 600 540 900 515 C1200 490 1400 530 1600 505 V600 H0 Z"/>' +
    acaciaTree(11, 1210, 510, 1.05) +      // mti mkubwa kulia
    acaciaTree(23, 300, 500, 0.62) +       // mti wa kati kushoto
    grassBlades(5) +
  '</svg>';

  // PICHA HALISI YA SAVANNA (link yake iko kwenye style.css, ".scene-photo")
  html += '<div class="scene-photo"></div>';

  // Tabaka ya rangi juu ya picha (inabadilisha anga: alfajiri, mchana, jioni, usiku)
  html += '<div class="scene-tint"></div>';

  // NDEGE: kundi la watano wanaoruka kwa umbo la V, na ndege watatu peke yao (ukubwa na kasi tofauti)
  const flock = [
    { dx: 0,   dy: 0,   flapDelay: 0 },
    { dx: -46, dy: 18,  flapDelay: -0.2 },
    { dx: -46, dy: -18, flapDelay: -0.4 },
    { dx: -92, dy: 36,  flapDelay: -0.1 },
    { dx: -92, dy: -36, flapDelay: -0.5 }
  ];
  html += '<div class="scene-birds">';
  flock.forEach(function (member) {
    html += birdSvg({ size: 40, top: 22, speed: 62, delay: -12, flap: 0.8, flapDelay: member.flapDelay, dx: member.dx, dy: member.dy });
  });
  html += birdSvg({ size: 58, top: 11, speed: 44, delay: -30, flap: 0.75 });
  html += birdSvg({ size: 34, top: 31, speed: 70, delay: -48, flap: 0.6 });
  html += birdSvg({ size: 72, top: 26, speed: 95, delay: -6, flap: 1.1 });
  html += '</div>';

  // Mwezi na nyota inayopita (usiku tu)
  html += '<div class="scene-night"><i class="scene-moon"></i><i class="shooting-star"></i></div>';

  document.getElementById('scene').innerHTML = html;
}


/* =====================================================
   HII NI MUONEKANO WA MTUMIAJI (CUSTOMIZE)
   Kila mtumiaji ana mipangilio yake: mandhari (inabadilika yenyewe), rangi kuu,
   mtindo wa vioo, mwendo, jina la kuonyeshwa na saa. Inahifadhiwa kwa email yake.
   ===================================================== */

const PREFS_KEY = 'rsphere-prefs:';
const LAST_SCENE_KEY = 'rsphere-scene';

// Mandhari tano: [kitambulisho, jina]
const SCENE_LOOKS = [
  ['sunset', 'Savanna sunset'], ['dawn', 'Golden dawn'], ['midday', 'Bright day'],
  ['twilight', 'Purple twilight'], ['night', 'Starry night']
];

// PICHA ZA RESTAURANT (Unsplash, matumizi ni bure).
// Kila mstari: [kitambulisho chako, jina linaloonekana, kitambulisho cha picha kwenye Unsplash].
// KUONGEZA PICHA: nakili mstari mmoja na ubadilishe maneno matatu. Kitambulisho cha picha ni ile sehemu
// ya "photo-..." kwenye link ya picha (mfano images.unsplash.com/photo-123-abc ... chukua "photo-123-abc").
// Picha ikishindwa kupakia (hakuna mtandao au link imekufa), mfumo inairuka yenyewe.
const RESTAURANT_PHOTOS = [
  // Zilizothibitishwa kuwepo kwenye Unsplash:
  ['r-warm', 'Warm dining room', 'photo-1780397453393-cfc5aac82666'],
  ['r-lamp', 'Lamp-lit table', 'photo-1762806883627-4bcbfad98a2c'],
  ['r-lantern', 'Lantern dining room', 'photo-1759893497816-129ce94f1b40'],
  ['r-sunlit', 'Sunlit cafe table', 'photo-1777008889704-31e1bcdd724e'],
  ['r-moody', 'Quiet cafe at night', 'photo-1758405155772-ef0f0077375c'],
  ['r-fairy', 'Warm fairy lights', 'photo-1566889110153-0a27cec38483'],
  ['r-modern', 'Modern restaurant', 'photo-1767041140131-b6cb2c40c00e'],
  // Zile mbili ulizoziweka mwenyewe kwenye style.css:
  ['r-plate', 'Chef plate', 'photo-1504674900247-0877df9cc836'],
  ['r-fine', 'Fine dining', 'photo-1414235077428-338989a2e8c0'],
  // Zinazojulikana, lakini sijazithibitisha (zikishindwa kupakia zinaruka zenyewe):
  ['r-bistro', 'Cozy bistro', 'photo-1517248135467-4c7edcad34c4'],
  ['r-bar', 'Restaurant bar', 'photo-1555396273-367ea4eb4db5'],
  ['r-hall', 'Dining hall', 'photo-1559339352-11d035aa65de'],
  ['r-dusk', 'Restaurant at dusk', 'photo-1552566626-52f8b828add9']
];

const MAX_MY_PHOTOS = 12;   // picha za mtumiaji zisizidi hizi

// Rangi kuu: [kitambulisho, jina, rangi kuu, rangi ya pili]
const ACCENTS = [
  ['sunset', 'Sunset', 'darkorange', 'gold'], ['ocean', 'Ocean', 'deepskyblue', 'lightskyblue'],
  ['savanna', 'Savanna', 'mediumseagreen', 'palegreen'], ['rose', 'Rose', 'hotpink', 'pink'],
  ['orchid', 'Orchid', 'orchid', 'plum'], ['coral', 'Coral', 'tomato', 'lightsalmon'],
  ['lagoon', 'Lagoon', 'darkturquoise', 'aquamarine']
];

// Mtindo wa vioo: giza (opacity) na ukungu (blur)
const GLASS_STYLES = { clear: ['Clear', '0.22', '4px'], soft: ['Soft', '0.42', '8px'], solid: ['Solid', '0.78', '14px'] };

// Mandhari ibadilike kila baada ya dakika ngapi (0 = kamwe)
const SCENE_EVERY = [[0, 'Never'], [1, 'Every minute'], [5, 'Every 5 minutes'], [15, 'Every 15 minutes'], [30, 'Every 30 minutes'], [60, 'Every hour']];

const DEFAULT_PREFS = {
  sceneMode: 'auto',        // auto = inabadilika yenyewe, fixed = moja tu
  sceneFixed: 'sunset',
  sceneEvery: 5,            // dakika
  sceneOnRefresh: true,     // ibadilike ukirefresh
  sceneSource: 'all',       // inabadilika kati ya: all | restaurant | savanna | mine
  accent: 'sunset',
  glass: 'soft',
  motion: true,             // ndege, nyota na picha inayosogea
  clock12: false,           // saa ya 12 (AM/PM)
  displayName: ''
};

let prefs = Object.assign({}, DEFAULT_PREFS);
let prefsOwner = '';        // email ambayo mipangilio yake imepakiwa ('' = ya kawaida, kabla ya kuingia)
let sceneLook = '';         // mandhari inayoonekana sasa
let sceneChangedAt = Date.now();

function loadPrefs(email) {
  prefs = Object.assign({}, DEFAULT_PREFS);
  prefsOwner = email;
  if (email) {
    try {
      Object.assign(prefs, JSON.parse(localStorage.getItem(PREFS_KEY + email)) || {});
    } catch (error) {
      prefs = Object.assign({}, DEFAULT_PREFS);
    }
  }
}

function savePrefs() {
  if (prefsOwner) {
    localStorage.setItem(PREFS_KEY + prefsOwner, JSON.stringify(prefs));
  }
}

// Weka rangi, vioo na mwendo kulingana na mipangilio
function applyPrefs() {
  const accent = ACCENTS.find(function (entry) { return entry[0] === prefs.accent; }) || ACCENTS[0];
  const glass = GLASS_STYLES[prefs.glass] || GLASS_STYLES.soft;
  const root = document.documentElement.style;
  root.setProperty('--accent', accent[2]);
  root.setProperty('--accent-light', accent[3]);
  root.setProperty('--glass-opacity', glass[1]);
  root.setProperty('--glass-blur', glass[2]);
  document.body.classList.toggle('no-motion', !prefs.motion);
}

let myPhotos = [];        // picha za mtumiaji aliyeingia: { id, name, kind, group, full, thumb }
const brokenLooks = {};   // picha zilizoshindwa kupakia (zinaruka hadi ukurasa upakiwe upya)
let appliedLook = '';     // mandhari inayoonekana kwa kweli sasa
let sceneToken = 0;       // inazuia mabadiliko ya zamani yasifute ya karibuni

// Link ya picha ya Unsplash yenye ukubwa na ubora uliochaguliwa
function unsplashUrl(photoId, width, quality) {
  return 'https://images.unsplash.com/' + photoId + '?auto=format&fit=crop&w=' + width + '&q=' + quality;
}

// Mandhari zote: zilizochorwa (savanna), picha za restaurant na picha za mtumiaji
function allLooks() {
  const looks = SCENE_LOOKS.map(function (look) {
    return { id: look[0], name: look[1], kind: 'savanna', group: 'savanna' };
  });
  RESTAURANT_PHOTOS.forEach(function (photo) {
    looks.push({ id: photo[0], name: photo[1], kind: 'photo', group: 'restaurant',
                 full: unsplashUrl(photo[2], 1920, 75), thumb: unsplashUrl(photo[2], 360, 60) });
  });
  return looks.concat(myPhotos);
}

function lookById(id) {
  return allLooks().find(function (look) { return look.id === id; });
}

// Mandhari zinazoweza kuchaguliwa yenyewe: kulingana na "Change between" na bila zilizoshindwa kupakia
function lookPool() {
  let pool = allLooks().filter(function (look) { return !brokenLooks[look.id]; });
  if (prefs.sceneSource !== 'all') {
    const chosen = pool.filter(function (look) { return look.group === prefs.sceneSource; });
    if (chosen.length > 0) {
      pool = chosen;
    }
  }
  return pool;
}

// Mandhari yoyote kwenye orodha isipokuwa ile iliyopo
function randomLookExcept(current) {
  const pool = lookPool();
  const others = pool.filter(function (look) { return look.id !== current; });
  const list = others.length > 0 ? others : pool;
  return list[Math.floor(Math.random() * list.length)].id;
}

// Pakia picha kwanza ili kujua kama inafanya kazi (inajibu true/false)
function preloadImage(url) {
  return new Promise(function (resolve) {
    const image = new Image();
    const timer = setTimeout(function () { resolve(false); }, 12000);
    image.onload = function () { clearTimeout(timer); resolve(true); };
    image.onerror = function () { clearTimeout(timer); resolve(false); };
    image.src = url;
  });
}

// Chora mandhari kwenye skrini (picha au iliyochorwa)
function paintScene(look) {
  const scene = document.getElementById('scene');
  if (look.kind === 'photo') {
    scene.dataset.kind = 'photo';
    scene.dataset.look = 'photo';
    scene.style.setProperty('--photo-url', 'url("' + look.full.replace(/"/g, '%22') + '")');
  } else {
    scene.dataset.kind = 'savanna';
    scene.dataset.look = look.id;
    scene.style.removeProperty('--photo-url');
  }
  appliedLook = look.id;
  document.body.classList.remove('scene-booting');

  // Mwendo wa kuzama ndani (zoom) uanze upya kila picha mpya inapoonekana
  const photo = scene.querySelector('.scene-photo');
  photo.style.animation = 'none';
  void photo.offsetWidth;
  photo.style.animation = '';
}

// Badilisha mandhari: inafifia kisha mpya inaonekana (instant = bila kufifia, byUser = mtumiaji amechagua mwenyewe).
// Picha inapakiwa kwanza; ikishindwa, mfumo inairuka na kuchagua nyingine.
function setSceneLook(id, instant, byUser) {
  const look = lookById(id) || lookById('sunset');
  const token = ++sceneToken;
  sceneChangedAt = Date.now();
  if (look.id === appliedLook && look.id === sceneLook) {
    return;
  }
  const previous = sceneLook;
  sceneLook = look.id;
  localStorage.setItem(LAST_SCENE_KEY, look.id);

  const show = function () {
    if (token !== sceneToken) {
      return;
    }
    if (instant || !appliedLook) {
      paintScene(look);
      return;
    }
    document.body.classList.add('scene-switching');
    setTimeout(function () {
      paintScene(look);
      document.body.classList.remove('scene-switching');
    }, 800);
  };

  if (look.kind !== 'photo') {
    show();
    return;
  }
  preloadImage(look.full).then(function (loaded) {
    if (token !== sceneToken) {
      return;
    }
    if (loaded) {
      show();
      return;
    }
    brokenLooks[look.id] = true;
    sceneLook = previous;
    if (byUser) {
      showToast('That photo could not be loaded. Check your internet.');
    }
    setSceneLook(randomLookExcept(look.id), instant);   // ruka kwenye nyingine
    refreshSceneCards();
  });
}

// Mtumiaji akiingia na akichagua "Keep one background", tumia ile aliyoichagua
function applySceneForPrefs() {
  if (prefs.sceneMode === 'fixed') {
    setSceneLook(prefs.sceneFixed);
  }
}

// Inaitwa kila sekunde 20: kama muda wa kubadilisha umefika, chagua mandhari mpya
function sceneTick() {
  if (prefs.sceneMode === 'auto' && prefs.sceneEvery > 0 && Date.now() - sceneChangedAt >= prefs.sceneEvery * 60000) {
    setSceneLook(randomLookExcept(sceneLook));
    refreshSceneCards();
  }
}

// ---------- Picha za mtumiaji (zinahifadhiwa kwenye kompyuta hii, kwa kila akaunti) ----------

let photoDbPromise = null;

// Fungua hifadhi ya picha (IndexedDB)
function photoDb() {
  if (!photoDbPromise) {
    photoDbPromise = new Promise(function (resolve, reject) {
      if (!window.indexedDB) {
        reject(new Error('No storage'));
        return;
      }
      const request = indexedDB.open('rsphere-photos', 1);
      request.onupgradeneeded = function () { request.result.createObjectStore('photos', { keyPath: 'id' }); };
      request.onsuccess = function () { resolve(request.result); };
      request.onerror = function () { reject(request.error); };
    });
  }
  return photoDbPromise;
}

function photoRequest(mode, action) {
  return photoDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      const request = action(db.transaction('photos', mode).objectStore('photos'));
      request.onsuccess = function () { resolve(request.result); };
      request.onerror = function () { reject(request.error); };
    });
  });
}

// Rekodi ya hifadhi -> mandhari inayoweza kuchaguliwa
function recordToLook(record) {
  const url = record.kind === 'url' ? record.url : URL.createObjectURL(record.blob);
  return { id: record.id, name: record.name, kind: 'photo', group: 'mine', full: url, thumb: url };
}

// Pakia picha za mtumiaji huyu (na usafishe za aliyekuwepo)
function loadMyPhotos(email) {
  myPhotos.forEach(function (look) {
    if (look.full.indexOf('blob:') === 0) {
      URL.revokeObjectURL(look.full);
    }
  });
  myPhotos = [];
  if (!email) {
    return Promise.resolve();
  }
  return photoRequest('readonly', function (store) { return store.getAll(); }).then(function (records) {
    myPhotos = records.filter(function (record) { return record.owner === email; })
      .sort(function (a, b) { return a.time - b.time; }).map(recordToLook);
  }).catch(function () {
    myPhotos = [];
  });
}

function saveMyPhoto(record) {
  return photoRequest('readwrite', function (store) { return store.put(record); }).then(function () {
    myPhotos.push(recordToLook(record));
  });
}

function removeMyPhoto(id) {
  const look = myPhotos.find(function (entry) { return entry.id === id; });
  myPhotos = myPhotos.filter(function (entry) { return entry.id !== id; });
  if (look && look.full.indexOf('blob:') === 0) {
    URL.revokeObjectURL(look.full);
  }
  return photoRequest('readwrite', function (store) { return store.delete(id); });
}

// Punguza picha ya mtumiaji (upana 1920, ubora mzuri) ili isile nafasi nyingi
function fileToBackground(file) {
  return new Promise(function (resolve, reject) {
    const url = URL.createObjectURL(file);
    const image = new Image();
    image.onload = function () {
      const scale = Math.min(1, 1920 / image.width, 1200 / image.height);
      const canvas = document.createElement('canvas');
      canvas.width = Math.round(image.width * scale);
      canvas.height = Math.round(image.height * scale);
      canvas.getContext('2d').drawImage(image, 0, 0, canvas.width, canvas.height);
      URL.revokeObjectURL(url);
      canvas.toBlob(function (blob) { return blob ? resolve(blob) : reject(new Error('Blob')); }, 'image/jpeg', 0.82);
    };
    image.onerror = function () {
      URL.revokeObjectURL(url);
      reject(new Error('Image'));
    };
    image.src = url;
  });
}

// Mtumiaji ameongeza picha: inakuwa background ya mfumo (inabaki hadi aibadilishe)
function useAsBackground(id) {
  prefs.sceneMode = 'fixed';
  prefs.sceneFixed = id;
  savePrefs();
  logAction('settings', 'Background photo added', (myPhotos.find(function (look) { return look.id === id; }) || {}).name || '');
  setSceneLook(id, false, true);
  renderCustomizeSettings();
  showToast('Your photo is now the background');
}

// Ongeza picha kutoka kwenye kompyuta (zaidi ya moja kwa mara moja)
function addPhotoFiles(files) {
  const list = Array.prototype.slice.call(files);
  showToast('Adding your photo...');
  let lastId = '';
  let chain = Promise.resolve();
  list.forEach(function (file) {
    chain = chain.then(function () {
      if (myPhotos.length >= MAX_MY_PHOTOS) {
        return null;
      }
      return fileToBackground(file).then(function (blob) {
        const record = { id: 'u-' + makeId(), owner: prefsOwner, kind: 'file', time: Date.now(),
                         name: file.name.replace(/\.[^.]+$/, '').slice(0, 24) || 'My photo', blob: blob };
        return saveMyPhoto(record).then(function () { lastId = record.id; });
      }).catch(function () {
        showToast('Could not use ' + file.name);
      });
    });
  });
  chain.then(function () {
    if (lastId) {
      useAsBackground(lastId);
    } else if (myPhotos.length >= MAX_MY_PHOTOS) {
      showToast('You can keep up to ' + MAX_MY_PHOTOS + ' photos. Remove one first.');
    }
  });
}

// Ongeza picha kwa link (inakaguliwa kwanza kama inafunguka)
function addPhotoLink(text) {
  if (!/^https?:\/\/\S+$/i.test(text)) {
    showToast('Enter a link that starts with https://');
    return;
  }
  if (myPhotos.length >= MAX_MY_PHOTOS) {
    showToast('You can keep up to ' + MAX_MY_PHOTOS + ' photos. Remove one first.');
    return;
  }
  preloadImage(text).then(function (loaded) {
    if (!loaded) {
      showToast('That link is not a picture that can be opened');
      return;
    }
    let host = 'Picture link';
    try {
      host = new URL(text).hostname.slice(0, 24);
    } catch (error) {
      host = 'Picture link';
    }
    const record = { id: 'u-' + makeId(), owner: prefsOwner, kind: 'url', time: Date.now(), name: host, url: text };
    saveMyPhoto(record).then(function () { useAsBackground(record.id); });
  }).catch(function () {
    showToast('Could not save that picture');
  });
}

// Mwanzo wa ukurasa: pakia mipangilio na picha za aliyekuwa ameingia, kisha uchague mandhari (inabadilika ukirefresh)
function initScene() {
  const email = localStorage.getItem(SESSION_KEY) || '';
  loadPrefs(email);
  applyPrefs();
  document.body.classList.add('scene-booting');     // mandhari imefichwa hadi ya kwanza ipakie
  setTimeout(function () { document.body.classList.remove('scene-booting'); }, 2500);
  setInterval(sceneTick, 20000);

  loadMyPhotos(email).then(function () {
    const last = localStorage.getItem(LAST_SCENE_KEY) || '';
    let look = last || 'sunset';
    if (prefs.sceneMode === 'fixed') {
      look = prefs.sceneFixed;
    } else if (prefs.sceneOnRefresh) {
      look = randomLookExcept(last);
    }
    setSceneLook(look, true);
  });
}

// ---------- Kitufe cha mtumiaji (juu kulia kwenye Order) ----------

// Jina linaloonyeshwa: jina alilochagua, au email
function shownName(account) {
  return prefs.displayName || account.email;
}

function renderUserChip(account) {
  const name = shownName(account);
  document.getElementById('user-initial').textContent = name.charAt(0);
  document.getElementById('user-name').textContent = name;
  document.getElementById('user-role-small').textContent = roleLabel(account);
  document.getElementById('menu-initial').textContent = name.charAt(0);
  document.getElementById('menu-name').textContent = name;
  document.getElementById('menu-email').textContent = account.email;
  document.getElementById('menu-email').hidden = !prefs.displayName;   // email ikishaonekana kama jina, isirudiwe
  document.getElementById('menu-role').textContent = roleLabel(account);
  document.getElementById('menu-company').textContent = account.companyName;
}

function closeUserMenu() {
  document.getElementById('user-menu').hidden = true;
  document.getElementById('user-chip').setAttribute('aria-expanded', 'false');
}

function setupUserMenu() {
  const chip = document.getElementById('user-chip');
  const menu = document.getElementById('user-menu');
  chip.addEventListener('click', function (event) {
    event.stopPropagation();
    menu.hidden = !menu.hidden;
    chip.setAttribute('aria-expanded', String(!menu.hidden));
  });
  document.addEventListener('click', function (event) {
    if (!menu.hidden && !menu.contains(event.target)) {
      closeUserMenu();
    }
  });
  document.getElementById('menu-logout').addEventListener('click', function () {
    closeUserMenu();
    logout();
  });
}

// ---------- Kurasa za Customize kwenye Settings ----------

// Badilisha mpangilio mmoja: hifadhi, tumia na uandike kwenye logi (owner anaona)
function changePref(key, value) {
  prefs[key] = value;
  savePrefs();
  applyPrefs();
  logAction('settings', 'Appearance changed', key + ': ' + value);
  renderCustomizeSettings();
}

// Vitufe vya kuchagua kimoja: options = [[thamani, jina]]
function fillChips(containerId, options, current, onPick) {
  const box = document.getElementById(containerId);
  box.innerHTML = '';
  options.forEach(function (option) {
    const chip = makeElement('button', 'chip' + (option[0] === current ? ' chip-active' : ''), option[1]);
    chip.type = 'button';
    chip.addEventListener('click', function () { onPick(option[0]); });
    box.appendChild(chip);
  });
}

// Weka alama kwenye kadi ya mandhari inayoonekana sasa
function refreshSceneCards() {
  document.querySelectorAll('.scene-card').forEach(function (card) {
    card.classList.toggle('is-on', card.dataset.look === sceneLook);
    card.classList.toggle('is-broken', !!brokenLooks[card.dataset.look]);
  });
}

function chooseScene(id) {
  setSceneLook(id, false, true);
  if (prefs.sceneMode === 'fixed') {
    changePref('sceneFixed', id);   // inabaki hii
  } else {
    refreshSceneCards();            // inaonekana sasa tu; inaendelea kubadilika yenyewe
  }
}

// Chora kadi za mandhari (picha ndogo + jina); picha za mtumiaji zina kitufe cha kuondoa
function renderSceneGrid(containerId, looks, removable) {
  const grid = document.getElementById(containerId);
  grid.innerHTML = '';
  if (looks.length === 0) {
    grid.appendChild(makeElement('p', 'list-empty', 'No photos yet. Upload one or paste a link.'));
  }
  looks.forEach(function (look) {
    const wrap = makeElement('div', 'scene-card-wrap');
    const card = makeElement('button', 'scene-card' + (look.id === sceneLook ? ' is-on' : '') + (brokenLooks[look.id] ? ' is-broken' : ''));
    card.type = 'button';
    card.dataset.look = look.id;
    const preview = makeElement('span', 'scene-preview' + (look.kind === 'photo' ? ' has-photo' : ' preview-' + look.id));
    if (look.kind === 'photo') {
      preview.style.backgroundImage = 'url("' + look.thumb.replace(/"/g, '%22') + '")';
    }
    card.appendChild(preview);
    card.appendChild(makeElement('span', '', look.name));
    card.addEventListener('click', function () { chooseScene(look.id); });
    wrap.appendChild(card);

    if (removable) {
      const remove = makeElement('button', 'scene-remove', '\u00d7');
      remove.type = 'button';
      remove.title = 'Remove this photo';
      remove.addEventListener('click', function () {
        if (!window.confirm('Remove this photo?')) {
          return;
        }
        removeMyPhoto(look.id).then(function () {
          if (prefs.sceneFixed === look.id) {
            prefs.sceneFixed = 'sunset';
            savePrefs();
          }
          if (sceneLook === look.id) {
            setSceneLook(randomLookExcept(look.id));
          }
          logAction('settings', 'Background photo removed', look.name);
          renderCustomizeSettings();
        });
      });
      wrap.appendChild(remove);
    }
    grid.appendChild(wrap);
  });
}

function renderCustomizeSettings() {
  // Mandhari: hali (yenyewe au moja tu)
  fillChips('scene-mode-chips', [['auto', 'Change automatically'], ['fixed', 'Keep one background']], prefs.sceneMode, function (mode) {
    if (mode === 'fixed') {
      prefs.sceneFixed = sceneLook || prefs.sceneFixed;   // ile inayoonekana sasa ndiyo inabaki
    }
    changePref('sceneMode', mode);
  });

  const auto = document.getElementById('scene-auto-options');
  auto.innerHTML = '';
  if (prefs.sceneMode === 'auto') {
    auto.appendChild(settingRow('Change when I refresh', 'A new background every time you reload the page', [
      makeSwitch(prefs.sceneOnRefresh, function (checked) { changePref('sceneOnRefresh', checked); })
    ]));
    const select = document.createElement('select');
    SCENE_EVERY.forEach(function (option) {
      select.appendChild(makeElement('option', '', option[1])).value = option[0];
    });
    select.value = prefs.sceneEvery;
    select.addEventListener('change', function () { changePref('sceneEvery', Number(select.value)); });
    auto.appendChild(settingRow('Change over time', 'How often the background changes while you work', [select]));
  }

  // "Change between": zote, picha za restaurant, savanna au picha zangu
  fillChips('scene-source-chips', [['all', 'All'], ['restaurant', 'Restaurant photos'], ['savanna', 'Savanna scenes'], ['mine', 'My photos']],
            prefs.sceneSource, function (source) { changePref('sceneSource', source); });
  document.getElementById('scene-source-box').hidden = prefs.sceneMode !== 'auto';

  renderSceneGrid('scene-grid-restaurant', allLooks().filter(function (look) { return look.group === 'restaurant'; }), false);
  renderSceneGrid('scene-grid', allLooks().filter(function (look) { return look.group === 'savanna'; }), false);
  renderSceneGrid('scene-grid-mine', myPhotos, true);
  document.getElementById('photo-note').textContent = myPhotos.length + ' of ' + MAX_MY_PHOTOS + ' photos. They stay on this computer, in your account.';
  document.getElementById('scene-hint').textContent = prefs.sceneMode === 'fixed'
    ? 'Tap a background to keep it.'
    : 'Tap a background to see it now. It keeps changing by itself.';

  // Rangi kuu
  const swatches = document.getElementById('accent-swatches');
  swatches.innerHTML = '';
  ACCENTS.forEach(function (accent) {
    const swatch = makeElement('button', 'swatch' + (accent[0] === prefs.accent ? ' is-on' : ''));
    swatch.type = 'button';
    const dot = makeElement('i');
    dot.style.backgroundColor = accent[2];
    swatch.appendChild(dot);
    swatch.appendChild(makeElement('span', '', accent[1]));
    swatch.addEventListener('click', function () { changePref('accent', accent[0]); });
    swatches.appendChild(swatch);
  });

  // Mtindo wa vioo na mwendo
  fillChips('glass-chips', Object.keys(GLASS_STYLES).map(function (key) { return [key, GLASS_STYLES[key][0]]; }), prefs.glass, function (key) {
    changePref('glass', key);
  });
  const motion = document.getElementById('motion-row');
  motion.innerHTML = '';
  motion.appendChild(settingRow('Animations', 'Flying birds, twinkling stars and the slowly moving photo', [
    makeSwitch(prefs.motion, function (checked) { changePref('motion', checked); })
  ]));

  // Dashboard: jina na saa
  document.getElementById('pref-name').value = prefs.displayName;
  fillChips('clock-chips', [[false, '24-hour'], [true, '12-hour (AM/PM)']], prefs.clock12, function (value) {
    changePref('clock12', value);
  });
}

function setupCustomize() {
  // Picha za mtumiaji: kupakia kutoka kompyuta na kuongeza kwa link
  document.getElementById('photo-upload-button').addEventListener('click', function () {
    document.getElementById('photo-upload').click();
  });
  document.getElementById('photo-upload').addEventListener('change', function (event) {
    addPhotoFiles(event.target.files);
    event.target.value = '';
  });
  document.getElementById('photo-link-form').addEventListener('submit', function (event) {
    event.preventDefault();
    addPhotoLink(document.getElementById('photo-link').value.trim());
    document.getElementById('photo-link').value = '';
  });

  document.getElementById('pref-name').addEventListener('change', function (event) {
    changePref('displayName', event.target.value.trim());
  });
  document.getElementById('customize-reset').addEventListener('click', function () {
    prefs = Object.assign({}, DEFAULT_PREFS);
    savePrefs();
    applyPrefs();
    logAction('settings', 'Appearance reset', '');
    renderCustomizeSettings();
    showToast('Back to the default look');
  });
}


/* =====================================================
   HII NI DATA YA MFUMO (MIPANGILIO, MENU, MEZA NA ODA)
   Kila akaunti ina data yake. Mfumo unaanza TUPU kabisa.
   ===================================================== */

const DATA_KEY = 'rsphere-data:';
const IMAGES_KEY = 'rsphere-images:';   // picha za bidhaa zinahifadhiwa tofauti ili nakala za akiba zisizidi ukubwa
let itemImages = {};                   // { idYaKitu: picha ndogo (data URL) }
let appData = null;          // data yote ya akaunti iliyoingia
let appEmail = '';           // akaunti ambayo data yake imepakiwa
let currentOrderId = null;   // oda inayoonekana kwenye ukurasa wa Ticket

const KITCHEN_NAMES = { none: 'Not sent', new: 'Waiting', preparing: 'Cooking', ready: 'Ready', served: 'Served' };
const TYPE_NAMES = { 'dine-in': 'Dine-in', takeaway: 'Takeaway', delivery: 'Self delivery' };
const METHOD_NAMES = { cash: 'Cash', mobile: 'Mobile money', card: 'Card' };

// Data tupu ya mwanzo
function defaultData() {
  return {
    settings: {
      businessName: '',          // jina kwenye risiti
      footer: 'Thank you, please come again!',
      tin: '',                   // namba ya TIN (inaonekana kwenye risiti)
      nonFiscal: true,           // chapisha mstari "Non-fiscal receipt" kwenye risiti
      nextNumber: 1001,          // namba ya oda inayofuata

      // ----- PAYMENT SETTINGS -----
      currency: 'TZS',
      decimals: 0,               // tarakimu baada ya nukta (0 au 2)
      roundTo: 0,                // kuzungusha jumla: 0 = hakuna, 10, 50, 100, 500, 1000
      roundMode: 'nearest',      // nearest | up | down
      paymentMethods: [          // njia za malipo (isCash = inauliza pesa alizoleta mteja na kutoa chenji)
        { id: 'cash', name: 'Cash', enabled: true, isCash: true },
        { id: 'mobile', name: 'Mobile money', enabled: true, isCash: false },
        { id: 'card', name: 'Card', enabled: true, isCash: false }
      ],
      taxName: 'Tax',
      taxPercent: 0,
      taxMode: 'add',            // add = inaongezwa juu ya bei, included = tayari ipo kwenye bei
      servicePercent: 0,
      serviceApplies: 'all',     // all | dine-in
      packing: { enabled: false, mode: 'order', amount: 0 },   // ada ya kufungia (takeaway na delivery tu)
      extraCharges: [],          // { id, name, type: fixed | percent, value, applies, enabled }
      discountEnabled: true,
      discountPresets: [5, 10, 15],   // vitufe vya haraka vya punguzo (%)
      discountLimit: 100,        // punguzo juu ya % hii linahitaji password (100 = kamwe)
      specialDiscounts: [],      // { id, name, type: percent | amount, value, enabled }

      // ----- STORE INFO -----
      store: {
        code: '',                          // nambari/kodi ya duka
        name: '',                          // jina la duka (la mwanzo = jina la kampuni)
        phone: '',                         // namba ya mawasiliano
        country: 'Tanzania',
        timeZone: 'Africa/Dar_es_Salaam',
        address: '',                       // mahali (anwani au eneo)
        lat: '',                           // latitudo na longitudo (si lazima)
        lng: '',
        hours: [],                         // saa za biashara: { id, days: everyday | five | weekend | custom, custom: [0-6], allDay, from, to }
        plan: '',                          // jina la kifurushi cha usajili
        expires: ''                        // tarehe ya kuisha kwa usajili (YYYY-MM-DD)
      }
    },
    categories: [],              // { id, name }
    items: [],                   // { id, name, price, categoryId, available }
    addons: [],                  // { id, name, price }: vitu vya ziada vyenye bei (mfano Extra cheese)
    modifiers: [],               // { id, name }: chaguo za bure (mfano No onions)
    zones: [],                   // { id, name, prefix, tables: [{ id, name, orderId }] }
    orders: [],                  // oda zote: wazi (open), zilizolipwa (paid), zilizofutwa (cancelled)
    trash: [],                   // vilivyofutwa (meza, kanda, menu): vinaweza kurejeshwa
    lastSnapshotDay: ''          // siku ya nakala ya mwisho ya akiba
  };
}

// Pakia data ya akaunti (mara moja kwa kila akaunti)
function ensureData(account) {
  currentAccount = account;
  currentUser = account.email;
  // Data ni ya biashara: wafanyakazi wote wa owner mmoja wanatumia data ileile
  if (appData && appEmail === account.businessEmail) {
    return;
  }
  appEmail = account.businessEmail;
  try {
    itemImages = JSON.parse(localStorage.getItem(IMAGES_KEY + appEmail)) || {};
  } catch (error) {
    itemImages = {};
  }
  let saved = null;
  try {
    saved = JSON.parse(localStorage.getItem(DATA_KEY + appEmail));
  } catch (error) {
    saved = null;
  }
  appData = Object.assign(defaultData(), saved || {});
  appData.settings = Object.assign(defaultData().settings, appData.settings);
  if (!appData.settings.businessName) {
    appData.settings.businessName = account.companyName;   // jina la kampuni ndilo la mwanzo kwenye risiti
  }
  // Taarifa za duka: changanya na za mwanzo ili sehemu mpya zisikose
  appData.settings.store = Object.assign(defaultData().settings.store, (saved && saved.settings && saved.settings.store) || {});
  if (!appData.settings.store.name) {
    appData.settings.store.name = account.companyName;
  }
  currentOrderId = null;
}

// Hifadhi data yote. Mara ya kwanza kila siku, nakala ya akiba inahifadhiwa pia.
function saveData() {
  const today = new Date().toDateString();
  const needsCopy = appData.lastSnapshotDay !== today;
  if (needsCopy) {
    appData.lastSnapshotDay = today;
  }
  try {
    localStorage.setItem(DATA_KEY + appEmail, JSON.stringify(appData));
  } catch (error) {
    showToast('Storage is full. Download a backup in Security.');
  }
  if (needsCopy) {
    saveSnapshot('Daily copy');
  }
}

// Hifadhi picha za bidhaa
function saveImages() {
  try {
    localStorage.setItem(IMAGES_KEY + appEmail, JSON.stringify(itemImages));
  } catch (error) {
    showToast('Storage is full. Remove some photos.');
  }
}

// Geuza picha uliyochagua kuwa picha ndogo ya mraba (240x240), ili isile nafasi nyingi
function fileToThumbnail(file) {
  return new Promise(function (resolve, reject) {
    const reader = new FileReader();
    reader.onload = function () {
      const image = new Image();
      image.onload = function () {
        const size = 240;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const side = Math.min(image.width, image.height);   // kata mraba katikati
        canvas.getContext('2d').drawImage(image, (image.width - side) / 2, (image.height - side) / 2, side, side, 0, 0, size, size);
        resolve(canvas.toDataURL('image/jpeg', 0.78));
      };
      image.onerror = reject;
      image.src = reader.result;
    };
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

// Kitambulisho cha kipekee kwa kila kitu (meza, oda, item...)
function makeId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

// Pesa kwa muundo wa TZS 1,000 (sarafu inatoka Settings)
function money(amount) {
  const decimals = appData.settings.decimals === 2 ? 2 : 0;
  const value = Math.abs(amount) < 0.005 ? 0 : amount;   // epuka "-0"
  return appData.settings.currency + ' ' +
    Number(value).toLocaleString('en-US', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
}

// Zungusha kiasi kwa hatua (step) na mwelekeo (nearest | up | down)
function roundWith(value, step, mode) {
  if (!step) {
    return value;
  }
  if (mode === 'up') {
    return Math.ceil(value / step) * step;
  }
  if (mode === 'down') {
    return Math.floor(value / step) * step;
  }
  return Math.round(value / step) * step;
}

// Njia ya malipo kwa id (null kama haipo)
function methodById(id) {
  return appData.settings.paymentMethods.find(function (method) { return method.id === id; }) || null;
}

// Jina la njia ya malipo lililohifadhiwa kwenye oda (jina la wakati wa malipo)
function paymentName(payment) {
  const method = methodById(payment.method);
  return payment.methodName || (method ? method.name : '') || METHOD_NAMES[payment.method] || payment.method;
}

// Je, njia hii ni ya cash (inatoa chenji)?
function paymentIsCash(payment) {
  return payment.isCash !== undefined ? payment.isCash : payment.method === 'cash';
}

// Jina la punguzo kwa ajili ya bili: "Discount - Staff meal (50%)"
function discountLabel(order) {
  const discount = order.discount;
  if (!discount) {
    return 'Discount';
  }
  return 'Discount' + (discount.label ? ' - ' + discount.label : '') + (discount.type === 'percent' ? ' (' + discount.value + '%)' : '');
}

// Namba yenye tarakimu mbili (1 -> 01)
function padNumber(number) {
  return number < 10 ? '0' + number : '' + number;
}

// Dakika zilizopita tangu muda fulani
function minutesSince(time) {
  return Math.max(0, Math.floor((Date.now() - time) / 60000));
}

// Tafuta oda kwa id (null kama haipo)
function getOrder(id) {
  return appData && id ? (appData.orders.find(function (order) { return order.id === id; }) || null) : null;
}

// Tafuta meza kwa id: inarudisha { zone, table } au null
function findTable(tableId) {
  for (let i = 0; i < appData.zones.length; i++) {
    const zone = appData.zones[i];
    for (let k = 0; k < zone.tables.length; k++) {
      if (zone.tables[k].id === tableId) {
        return { zone: zone, table: zone.tables[k] };
      }
    }
  }
  return null;
}

// Oda wazi ya meza (null kama meza haina oda)
function tableOrder(table) {
  const order = getOrder(table.orderId);
  return order && order.status === 'open' ? order : null;
}

// Hali ya oda wazi: "confirm" = bado kuna vitu havijatumwa jikoni, "unpaid" = vyote vimetumwa, inasubiri malipo
function orderState(order) {
  const waiting = order.lines.length === 0 || order.lines.some(function (line) { return !line.sent; });
  return waiting ? 'confirm' : 'unpaid';
}

// Hali ya meza: available / confirm / unpaid
function tableState(table) {
  const order = tableOrder(table);
  return order ? orderState(order) : 'available';
}

// Malipo yote ya oda (oda za zamani zenye malipo moja zinageuzwa kuwa orodha)
function orderPayments(order) {
  if (order.payments && order.payments.length) {
    return order.payments;
  }
  if (order.payment) {
    return [{ method: order.payment.method, methodName: order.payment.methodName, isCash: order.payment.isCash,
              amount: order.final ? order.final.total : 0, received: order.payment.received, change: order.payment.change }];
  }
  return [];
}

// Kiasi kilichokwisha kulipwa na deni lililobaki (kwa oda iliyogawanywa)
function paidSoFar(order) {
  let sum = 0;
  orderPayments(order).forEach(function (payment) { sum += payment.amount; });
  return sum;
}

function orderBalance(order) {
  return Math.max(0, Math.round(orderTotals(order).total) - Math.round(paidSoFar(order)));
}

// Majina ya njia za malipo zilizotumika (mfano "Cash + Mobile money")
function paymentSummary(order) {
  const names = [];
  orderPayments(order).forEach(function (payment) {
    const name = paymentName(payment);
    if (names.indexOf(name) === -1) {
      names.push(name);
    }
  });
  return names.join(' + ');
}

// ---------- REFUND ----------

// Kiasi kilichorudishwa kwa oda (jumla ya refund zake zote)
function refundedAmount(order) {
  let sum = 0;
  (order.refunds || []).forEach(function (refund) { sum += refund.amount; });
  return sum;
}

function refundableQty(line) {
  return line.qty - (line.refunded || 0);
}

// Je, kuna kitu bado kinachoweza kurudishiwa pesa?
function isRefundable(order) {
  return order.status === 'paid' && order.lines.some(function (line) { return refundableQty(line) > 0; });
}

// Hesabu refund kwa idadi zilizochaguliwa ({ lineId: idadi }).
// Kiasi = thamani ya vitu (pamoja na add-ons) kikizidishwa na uwiano wa jumla iliyolipwa kwa thamani ya vitu,
// kwa hiyo punguzo, huduma na kodi vinarudishwa kwa uwiano. Ukirudisha vyote vilivyobaki, kiasi kinakamilisha jumla halisi.
function computeRefund(order, quantities) {
  const ratio = order.final.subtotal > 0 ? order.final.total / order.final.subtotal : 1;
  let value = 0;
  let quantity = 0;
  let remaining = 0;
  order.lines.forEach(function (line) {
    const chosen = quantities[line.id] || 0;
    value += lineUnitPrice(line) * chosen;
    quantity += chosen;
    remaining += refundableQty(line) - chosen;
  });
  let amount = Math.round(value * ratio);
  if (quantity > 0 && remaining === 0) {
    amount = Math.round(order.final.total) - refundedAmount(order);
  }
  return { amount: Math.max(0, amount), quantity: quantity };
}

// Bei ya kitu kimoja pamoja na add-ons zake
function lineUnitPrice(line) {
  let price = line.price;
  (line.addons || []).forEach(function (addon) { price += addon.price; });
  return price;
}

// Jumla ya mstari mzima (bei ya kitu na add-ons zake, mara idadi)
function lineTotal(line) {
  return lineUnitPrice(line) * line.qty;
}

// Jumla ya oda: vitu, punguzo, huduma, ada ya kufungia, ada nyingine, kodi, kuzungusha na jumla kuu
function orderTotals(order) {
  const settings = appData.settings;
  const isDineIn = order.type === 'dine-in';

  let subtotal = 0;
  let quantity = 0;
  order.lines.forEach(function (line) {
    subtotal += lineTotal(line);
    quantity += line.qty;
  });

  // Punguzo
  let discount = 0;
  if (order.discount) {
    discount = order.discount.type === 'percent' ? subtotal * order.discount.value / 100 : order.discount.value;
  }
  discount = Math.min(discount, subtotal);
  const afterDiscount = subtotal - discount;

  // Ada ya huduma (kwa oda zote au dine-in tu)
  const service = (settings.serviceApplies === 'all' || isDineIn) ? afterDiscount * settings.servicePercent / 100 : 0;

  // Ada ya kufungia: takeaway na delivery tu
  let packing = 0;
  if (settings.packing.enabled && !isDineIn) {
    packing = settings.packing.mode === 'item' ? settings.packing.amount * quantity : settings.packing.amount;
  }

  // Ada nyingine (zilizowashwa na zinazohusu aina hii ya oda)
  const extras = [];
  let extrasTotal = 0;
  settings.extraCharges.forEach(function (charge) {
    if (!charge.enabled || (charge.applies !== 'all' && charge.applies !== order.type)) {
      return;
    }
    const amount = charge.type === 'percent' ? afterDiscount * charge.value / 100 : charge.value;
    if (amount > 0) {
      extras.push({ name: charge.name, amount: amount });
      extrasTotal += amount;
    }
  });

  // Kodi: inaongezwa juu ya bei, au tayari ipo kwenye bei (inaonyeshwa tu)
  const base = afterDiscount + service + packing + extrasTotal;
  const included = settings.taxMode === 'included';
  const tax = included ? base - base / (1 + settings.taxPercent / 100) : base * settings.taxPercent / 100;
  const beforeRounding = included ? base : base + tax;

  // Kuzungusha jumla kuu
  const total = roundWith(beforeRounding, settings.roundTo, settings.roundMode);

  return {
    subtotal: subtotal, discount: discount, service: service, packing: packing,
    extras: extras, tax: tax, taxIncluded: included, rounding: total - beforeRounding, total: total,
    serviceLabel: 'Service fee (' + settings.servicePercent + '%)',
    taxLabel: settings.taxName + ' (' + settings.taxPercent + '%)' + (included ? ' incl.' : '')
  };
}

// Mistari ya bili (bila "Total"): inatumika kwenye ukurasa wa Ticket na kwenye risiti
function totalLines(order, totals) {
  const lines = [['Subtotal', money(totals.subtotal)]];
  if (totals.discount > 0) {
    lines.push([discountLabel(order), '- ' + money(totals.discount)]);
  }
  if (totals.service > 0) {
    lines.push([totals.serviceLabel || 'Service fee', money(totals.service)]);
  }
  if (totals.packing > 0) {
    lines.push(['Packing fee', money(totals.packing)]);
  }
  (totals.extras || []).forEach(function (extra) {
    lines.push([extra.name, money(extra.amount)]);
  });
  if (totals.tax > 0) {
    lines.push([totals.taxLabel || 'Tax', money(totals.tax)]);
  }
  if (Math.abs(totals.rounding || 0) >= 0.005) {
    lines.push(['Rounding', (totals.rounding > 0 ? '+ ' : '- ') + money(Math.abs(totals.rounding))]);
  }
  return lines;
}

// Jina la oda linaloonekana: "Main Hall · T02" au "Takeaway · Asha"
function orderTitle(order) {
  if (order.type === 'dine-in') {
    return order.zoneName + ' \u00b7 ' + order.tableName;
  }
  return TYPE_NAMES[order.type] + (order.channel === 'online' ? ' (Online)' : '') + (order.customer ? ' \u00b7 ' + order.customer : '');
}

// Rejea ya oda kwa ajili ya logi: namba na mahali, BILA jina la mteja (logi haifutiki, kwa hiyo haibebi data binafsi)
function orderRef(order) {
  return '#' + order.number + ' ' + (order.type === 'dine-in' ? order.zoneName + '/' + order.tableName : TYPE_NAMES[order.type]);
}

// Tengeneza oda mpya (tableId = null kwa takeaway/delivery)
function createOrder(type, tableId, extra) {
  const order = {
    id: makeId(),
    number: appData.settings.nextNumber,
    type: type,
    tableId: tableId,
    tableName: '',
    zoneName: '',
    customer: extra.customer || '',
    guests: extra.guests || 0,
    channel: tableId ? 'store' : (extra.channel || 'store'),   // store = dukani, online = mtandaoni
    lines: [],               // { id, itemId, name, price, qty, note, sent }
    discount: null,          // { type: 'percent' | 'amount', value }
    status: 'open',
    kitchen: 'none',
    createdAt: Date.now(),
    sentAt: 0,
    owner: currentUser
  };
  appData.settings.nextNumber++;

  if (tableId) {
    const found = findTable(tableId);
    order.tableName = found.table.name;
    order.zoneName = found.zone.name;
    found.table.orderId = order.id;   // meza sasa ina oda
  }
  appData.orders.push(order);
  logAction('order', 'Order started', orderRef(order));
  saveData();
  return order;
}

// Achia meza ya oda (inapolipwa, inapofutwa au kuhamishwa)
function freeTable(order) {
  if (order.tableId) {
    const found = findTable(order.tableId);
    if (found && found.table.orderId === order.id) {
      found.table.orderId = null;
    }
  }
}

// Futa oda (haijalipwa)
function cancelOrder(order) {
  logAction('void', 'Order cancelled', orderRef(order) + ', ' + order.lines.length + ' lines, total ' + money(orderTotals(order).total));
  order.status = 'cancelled';
  order.cancelledAt = Date.now();
  freeTable(order);
  saveData();
}

// Hamisha oda kwenda meza nyingine iliyo wazi
function moveOrder(order, targetTableId) {
  const target = findTable(targetTableId);
  if (!target || tableOrder(target.table)) {
    return;
  }
  freeTable(order);
  target.table.orderId = order.id;
  order.tableId = target.table.id;
  order.tableName = target.table.name;
  order.zoneName = target.zone.name;
  logAction('order', 'Order moved', orderRef(order) + ' to ' + target.zone.name + ' / ' + target.table.name);
  saveData();
}


/* =====================================================
   HII NI ROUTER (KUBADILISHA KATI YA KURASA)
   Kurasa zote ziko ndani ya index.html. Anwani (#login, #signup,
   #dashboard, #tables, #ticket, #kitchen, #records, #settings)
   ndiyo inaamua ukurasa upi uonekane.
   ===================================================== */

const VIEW_NAMES = ['login', 'signup', 'dashboard', 'tables', 'ticket', 'kitchen', 'records', 'report', 'settings'];
// Ruhusa inayohitajika kuingia kila ukurasa (Settings inafunguka kwa wote, lakini makundi yake yanachujwa kwa ruhusa)
const VIEW_PERMISSIONS = { tables: 'order', ticket: 'order', kitchen: 'kitchen', records: 'records', report: 'report' };
const APP_VIEWS = ['tables', 'ticket', 'kitchen'];   // kurasa za Order zenye dock ya kushoto (Settings na Order Record zina muundo wake)

function route() {
  // Anwani inaweza kuwa "#settings/log": sehemu ya kwanza ni ukurasa, ya pili ni ukurasa mdogo wa Settings
  const parts = window.location.hash.replace('#', '').split('/');
  let name = parts[0];
  let sub = parts[1] || '';
  let sub2 = parts[2] || '';
  if (name === 'order') {
    name = 'tables';   // jina la zamani la ukurasa
  }
  if (name === 'security') {
    name = 'settings'; // Security sasa iko ndani ya Settings
    sub = 'security';
    sub2 = 'log';
  }
  const account = getCurrentAccount();
  currentAccount = account;
  currentUser = account ? account.email : '';
  if (account) {
    ensureData(account);
  }

  // Muonekano ni wa kila mtumiaji: pakia wa aliyeingia (au rudisha wa kawaida akitoka)
  if ((account ? account.email : '') !== prefsOwner) {
    const email = account ? account.email : '';
    loadPrefs(email);
    applyPrefs();
    loadMyPhotos(email).then(function () {
      if (email) {
        applySceneForPrefs();
      } else if (String(sceneLook).indexOf('u-') === 0) {
        setSceneLook(randomLookExcept(sceneLook));   // amekwisha toka: picha yake isibaki skrinini
      }
      renderCustomizeSettings();
    });
  }

  // Anwani isiyojulikana: peleka dashboard (ameingia) au login (hajaingia)
  if (VIEW_NAMES.indexOf(name) === -1) {
    name = account ? 'dashboard' : 'login';
  }
  // Ukurasa wowote isipokuwa login na signup unahitaji kuingia kwanza
  if (!account && name !== 'login' && name !== 'signup') {
    name = 'login';
  }
  // Aliyeshaingia hahitaji login wala signup
  if (account && (name === 'login' || name === 'signup')) {
    name = 'dashboard';
  }
  // Ticket inahitaji oda iliyochaguliwa
  if (name === 'ticket' && !(account && getOrder(currentOrderId))) {
    name = 'tables';
  }
  // Ukurasa unaohitaji ruhusa ambayo mtumiaji hana: mrudishe dashboard
  if (account && VIEW_PERMISSIONS[name] && !can(VIEW_PERMISSIONS[name])) {
    name = 'dashboard';
    showToast('You do not have access to that page');
  }

  // Onyesha ukurasa mmoja tu, ficha mingine
  VIEW_NAMES.forEach(function (viewName) {
    document.getElementById('view-' + viewName).hidden = viewName !== name;
  });
  const isApp = APP_VIEWS.indexOf(name) !== -1;
  document.body.dataset.view = name;                                   // CSS inatumia hii kubadili mandhari
  document.body.classList.toggle('app-mode', isApp);                   // app-mode = dock inaonekana
  document.body.classList.toggle('settings-mode', name === 'settings'); // settings-mode = muundo wa simu
  document.body.classList.toggle('records-mode', name === 'records' || name === 'report');   // ukurasa wa Order Record na Report
  document.getElementById('logout-button').hidden = name !== 'dashboard';

  // Dock: onyesha ukurasa wa sasa (Ticket inahesabiwa kama Tables)
  const dockKey = name === 'ticket' ? 'tables' : name;
  document.querySelectorAll('.dock-item[data-dock]').forEach(function (item) {
    item.classList.toggle('dock-active', item.dataset.dock === dockKey);
  });

  // Dock: onyesha tu kurasa ambazo mtumiaji ana ruhusa nazo
  document.querySelectorAll('.dock-item[data-permission]').forEach(function (item) {
    item.hidden = !can(item.dataset.permission);
  });

  closeOverlays();
  window.scrollTo(0, 0);

  // Weka anwani sahihi bila kuanzisha route() tena
  const path = name === 'settings' ? resolveSettingsPath(sub, sub2) : { group: '', item: '' };
  const reportName = name === 'report' ? (REPORT_PAGE_IDS.indexOf(sub) !== -1 ? sub : 'overview') : '';
  const expectedHash = '#' + name + (path.group ? '/' + path.group + (path.item ? '/' + path.item : '') : '') + (reportName ? '/' + reportName : '');
  if (window.location.hash !== expectedHash) {
    history.replaceState(null, '', expectedHash);
  }

  // Jaza ukurasa mpya
  if (name === 'dashboard') { enterDashboard(account); }
  if (name === 'tables') { enterTables(account); }
  if (name === 'ticket') { renderTicket(); }
  if (name === 'kitchen') { renderKitchen(); }
  if (name === 'records') { enterRecords(); }
  if (name === 'report') { enterReport(sub); }
  if (name === 'settings') { renderSettings(path.group, path.item); }
}

// Funga madirisha yote na drawer (ukurasa ukibadilika)
function closeOverlays() {
  document.querySelectorAll('.modal-backdrop').forEach(function (modal) {
    modal.classList.remove('modal-open');
  });
  document.getElementById('drawer').classList.remove('drawer-open');
  document.getElementById('drawer-backdrop').classList.remove('drawer-open');
  closeUserMenu();
  selectedTableId = null;
}

function openModal(id) {
  document.getElementById(id).classList.add('modal-open');
}

function closeModal(id) {
  document.getElementById(id).classList.remove('modal-open');
}

// Ujumbe mfupi unaotokea chini kwa sekunde chache
function showToast(text) {
  const toast = document.getElementById('toast');
  toast.textContent = text;
  toast.classList.add('toast-show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(function () {
    toast.classList.remove('toast-show');
  }, 2200);
}


/* =====================================================
   HII NI LOGIN PAGE
   ===================================================== */

function setupLogin() {
  document.getElementById('login-form').addEventListener('submit', async function (event) {
    event.preventDefault();   // zuia ukurasa kujipakia upya
    showMessage('login-message', '');
    document.getElementById('login-message').className = 'form-message';

    const result = await loginAccount(
      document.getElementById('login-account').value,
      document.getElementById('login-password').value
    );

    if (result.ok) {
      document.getElementById('login-password').value = '';   // futa password kwenye kisanduku
      window.location.hash = '#dashboard';
      route();
    } else {
      showMessage('login-message', result.message);            // kosa: lionyeshe
    }
  });
}


/* =====================================================
   HII NI SIGNUP PAGE
   ===================================================== */

// Onyesha/ficha sehemu za fomu kulingana na aina ya akaunti iliyochaguliwa
function updateSignupFields() {
  const role = document.getElementById('signup-role').value;
  const isOwner = role === 'owner';
  document.getElementById('field-company').hidden = !isOwner;           // jina la kampuni: owner tu
  document.getElementById('signup-company').required = isOwner;
  document.getElementById('field-owner').hidden = isOwner;              // email ya owner: wafanyakazi tu
  document.getElementById('signup-owner').required = !isOwner;
  document.getElementById('field-role-name').hidden = role !== 'custom'; // jina la jukumu: "Other" tu
  document.getElementById('signup-role-name').required = role === 'custom';
  document.getElementById('role-hint').textContent = isOwner
    ? 'You are the boss: you set up the business and can see everything everyone does.'
    : 'The owner must approve your account. Everything you do is recorded for the owner to see.';
}

// Moduli iliyofungwa ikibonyezwa: ujumbe mfupi, hakuna kuhama ukurasa
function setupLockedModules() {
  document.querySelector('.plate').addEventListener('click', function (event) {
    const module = event.target.closest('.module');
    if (module && module.classList.contains('is-locked')) {
      event.preventDefault();
      showToast('You do not have access to this yet. Ask the owner.');
    }
  });
}

function setupSignup() {
  const select = document.getElementById('signup-role');
  ROLE_OPTIONS.forEach(function (option) {
    select.appendChild(makeElement('option', '', option[1])).value = option[0];
  });
  select.addEventListener('change', updateSignupFields);
  updateSignupFields();

  document.getElementById('signup-form').addEventListener('submit', async function (event) {
    event.preventDefault();
    showMessage('signup-message', '');

    const role = select.value;
    const isOwner = role === 'owner';
    const companyName = document.getElementById('signup-company').value;
    const ownerEmail = document.getElementById('signup-owner').value;
    const roleName = document.getElementById('signup-role-name').value;
    const email = document.getElementById('signup-account').value;
    const password = document.getElementById('signup-password').value;
    const confirmPassword = document.getElementById('signup-confirm').value;

    // Ukaguzi wa makosa (badilisha 6 ukitaka password ndefu zaidi)
    if (isOwner && companyName.trim() === '') {
      showMessage('signup-message', 'Please enter your company name.');
      return;
    }
    if (!isOwner && ownerEmail.trim() === '') {
      showMessage('signup-message', 'Please enter the owner email.');
      return;
    }
    if (role === 'custom' && roleName.trim() === '') {
      showMessage('signup-message', 'Please type your role.');
      return;
    }
    if (password.length < 6) {
      showMessage('signup-message', 'Password must be at least 6 characters.');
      return;
    }
    if (password !== confirmPassword) {
      showMessage('signup-message', 'Passwords do not match.');
      return;
    }

    const result = await registerAccount({
      role: role, roleName: roleName, companyName: companyName, ownerEmail: ownerEmail, email: email, password: password
    });
    if (!result.ok) {
      showMessage('signup-message', result.message);   // mfano: email tayari imetumika
      return;
    }

    document.getElementById('signup-form').reset();
    updateSignupFields();
    if (result.pending) {
      // Mfanyakazi: anasubiri idhini ya owner, kwa hiyo anarudi kwenye login akiwa na ujumbe
      window.location.hash = '#login';
      route();
      showMessage('login-message', 'Request sent. The owner must approve your account before you can log in.');
      document.getElementById('login-message').className = 'form-message is-info';
    } else {
      window.location.hash = '#dashboard';
      route();
    }
  });
}


/* =====================================================
   HII NI DASHBOARD
   ===================================================== */

// Inaitwa kila dashboard inapofunguka: jaza jina la kampuni na email
function enterDashboard(account) {
  document.getElementById('company-name').textContent = account.companyName;
  document.getElementById('user-email').textContent = shownName(account);
  document.getElementById('user-email').title = account.email;
  document.getElementById('user-role').textContent = roleLabel(account);

  // Moduli zote zinabaki zikionekana kwa kila mtu. Asiye na ruhusa anaiona ikiwa imefungwa (kufuli),
  // na kuibonyeza hakumpeleki popote hadi apewe access.
  const modules = Array.prototype.slice.call(document.querySelectorAll('.plate .module'));
  modules.forEach(function (module, index) {
    module.hidden = false;
    module.style.setProperty('--i', index);
    if (!module.dataset.href) {
      module.dataset.href = module.getAttribute('href');
    }
    const needed = (module.dataset.permission || '').split(' ').filter(Boolean);
    const allowed = needed.length === 0 || needed.some(can);
    module.classList.toggle('is-locked', !allowed);
    module.setAttribute('aria-disabled', String(!allowed));

    // Kufuli ndogo kwenye moduli iliyofungwa
    const badge = module.querySelector('.lock-badge');
    if (!allowed && !badge) {
      module.appendChild(makeElement('i', 'lock-badge'));
    } else if (allowed && badge) {
      badge.remove();
    }

    if (!allowed) {
      module.removeAttribute('href');   // hakuna anwani ya kwenda
    } else {
      // Mfanyakazi wa jikoni peke yake anaelekezwa moja kwa moja kwenye Kitchen
      module.setAttribute('href', module.dataset.href === '#tables' && !can('order') && can('kitchen') ? '#kitchen' : module.dataset.href);
    }
  });
  document.querySelector('.plate').style.setProperty('--count', modules.length);

  updateClock();
  refreshSubscriptionNotice();
}

// Salamu na saa (inasasishwa kila sekunde)
function updateClock() {
  const now = new Date();
  const zone = appData ? appData.settings.store.timeZone : undefined;   // saa ya duka (Store info > Time zone)

  // Andika wakati kwa saa ya duka (ikishindikana, tumia saa ya kifaa)
  const format = function (options) {
    try {
      return now.toLocaleString('en-GB', Object.assign({ timeZone: zone }, options));
    } catch (error) {
      return now.toLocaleString('en-GB', options);
    }
  };

  // Salamu kulingana na saa ya siku
  const hour = Number(format({ hour: '2-digit', hourCycle: 'h23' }));
  let greeting = 'Good morning';
  if (hour >= 12 && hour < 17) {
    greeting = 'Good afternoon';
  } else if (hour >= 17) {
    greeting = 'Good evening';
  }

  document.getElementById('greeting').textContent = greeting;
  document.getElementById('clock-time').textContent = prefs.clock12
    ? format({ hour: 'numeric', minute: '2-digit', hour12: true }).toUpperCase()
    : format({ hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  document.getElementById('clock-date').textContent = format({ weekday: 'long', day: 'numeric', month: 'long' });
}


/* =====================================================
   HII NI TABLES (RAMANI YA MEZA)
   Kanda (zones) zinabeba meza. Meza yenye oda inapata rangi:
   kijani = "To Confirm" (vitu bado havijatumwa jikoni),
   rangi kuu = "Unpaid" (imetumwa jikoni, inasubiri malipo).
   ===================================================== */

let filterStatus = 'all';      // all | available | confirm | unpaid
let searchText = '';           // maandishi ya kutafuta
let selectedTableId = null;    // meza iliyochaguliwa (drawer iko wazi)
let newOrderType = 'takeaway'; // aina ya oda mpya isiyo na meza
let newOrderChannel = 'store'; // chanzo chake: store (dukani) au online (mtandaoni)

// Inaitwa kila Tables inapofunguka
function enterTables(account) {
  // Kuongeza kanda na meza kunahitaji ruhusa ya settings
  ['add-zone-button', 'add-table-button'].forEach(function (id) {
    document.getElementById(id).hidden = !can('settings');
  });
  renderUserChip(account);
  renderTables();
}

// Je, hali hii inalingana na filter iliyochaguliwa?
function statusMatches(state) {
  return filterStatus === 'all' || state === filterStatus;
}

// Hesabu meza na oda za kila hali, kisha ziandike kwenye chips
function updateCounts() {
  const counts = { available: 0, confirm: 0, unpaid: 0 };
  appData.zones.forEach(function (zone) {
    zone.tables.forEach(function (table) {
      counts[tableState(table)]++;
    });
  });
  appData.orders.forEach(function (order) {
    if (order.status === 'open' && !order.tableId) {
      counts[orderState(order)]++;     // takeaway na delivery pia zinahesabiwa
    }
  });
  Object.keys(counts).forEach(function (status) {
    document.getElementById('count-' + status).textContent = counts[status];
  });
}

// Tengeneza meza moja ya mviringo (pamoja na viti 4)
function createTable(table) {
  const state = tableState(table);
  const order = tableOrder(table);
  const isOpen = state !== 'available';

  const button = makeElement('button', 'table status-' + state + (table.id === selectedTableId ? ' table-selected' : ''));
  button.type = 'button';

  // Viti vinne kuzunguka meza
  ['top', 'right', 'bottom', 'left'].forEach(function (side) {
    button.appendChild(makeElement('i', 'chair chair-' + side));
  });

  // Pete ya muda kwa meza zenye oda (dakika 60 = pete kamili)
  if (isOpen) {
    const ring = makeElement('span', 'table-ring');
    ring.style.setProperty('--progress', Math.min(minutesSince(order.createdAt) / 60, 1) * 100 + '%');
    button.appendChild(ring);
  }

  // Jina na maelezo mafupi ndani ya meza
  const face = makeElement('span', 'table-face');
  face.appendChild(makeElement('strong', 'table-name', table.name));
  face.appendChild(makeElement('small', 'table-meta', isOpen ? minutesSince(order.createdAt) + ' min' : 'Free'));
  if (isOpen) {
    face.appendChild(makeElement('small', 'table-meta', money(orderTotals(order).total)));
  }
  button.appendChild(face);

  button.addEventListener('click', function () {
    selectTable(table.id);
  });
  return button;
}

// Chora oda za takeaway na delivery (zisizo na meza)
function renderOffTable() {
  const section = document.getElementById('offtable');
  const list = document.getElementById('offtable-list');
  list.innerHTML = '';

  const orders = appData.orders.filter(function (order) {
    const text = ('#' + order.number + ' ' + orderTitle(order)).toLowerCase();
    return order.status === 'open' && !order.tableId &&
           statusMatches(orderState(order)) && text.includes(searchText);
  });

  section.hidden = orders.length === 0;

  orders.forEach(function (order) {
    const card = makeElement('button', 'order-card status-' + orderState(order));
    card.type = 'button';
    card.appendChild(makeElement('strong', '', '#' + order.number));
    card.appendChild(makeElement('small', '', orderTitle(order)));
    card.appendChild(makeElement('small', '', minutesSince(order.createdAt) + ' min \u00b7 ' + money(orderTotals(order).total)));
    card.addEventListener('click', function () {
      openTicket(order.id);
    });
    list.appendChild(card);
  });
}

// Chora kanda zote za meza kulingana na filter na search
function renderTables() {
  const container = document.getElementById('zones');
  container.innerHTML = '';   // futa vya zamani
  renderOffTable();

  // Hali ya mwanzo: hakuna kanda hata moja
  if (appData.zones.length === 0) {
    const empty = makeElement('div', 'empty-state glass');
    empty.appendChild(makeElement('p', 'eyebrow', 'Fresh start'));
    empty.appendChild(makeElement('h2', '', 'No tables yet'));
    empty.appendChild(makeElement('p', '', 'Create your first zone, for example "Main Hall", and choose how many tables it has. You can also start a takeaway order without any table.'));
    if (can('settings')) {
      const button = makeElement('button', 'add-zone', '+ Create first zone');
      button.type = 'button';
      button.addEventListener('click', openZoneModal);
      empty.appendChild(button);
    } else {
      empty.appendChild(makeElement('p', '', 'Ask the owner or a manager to set up the tables.'));
    }
    container.appendChild(empty);
    updateCounts();
    return;
  }

  const isFiltering = filterStatus !== 'all' || searchText !== '';

  appData.zones.forEach(function (zone) {
    // Chagua meza zinazolingana na filter na search
    const matches = zone.tables.filter(function (table) {
      return statusMatches(tableState(table)) && table.name.toLowerCase().includes(searchText);
    });

    // Wakati wa filter/search, kanda lisilo na meza zinazolingana halionyeshwi
    if (matches.length === 0 && (isFiltering || zone.tables.length > 0)) {
      return;
    }

    const openCount = zone.tables.filter(function (table) { return tableState(table) !== 'available'; }).length;

    // Kanda: kichwa (jina, vitufe, idadi) + meza
    const section = makeElement('section', 'zone glass');
    const head = makeElement('header', 'zone-head');

    const left = makeElement('div', 'zone-head-left');
    left.appendChild(makeElement('h2', 'zone-title', zone.name));
    const actions = makeElement('div', 'zone-actions');

    const addButton = makeElement('button', 'mini-button', '+ Table');
    addButton.type = 'button';
    addButton.addEventListener('click', function () { openTableModal(zone.id); });
    if (can('settings')) {
      actions.appendChild(addButton);
    }

    // Kanda linaweza kufutwa kama hakuna meza yenye oda (na una ruhusa ya settings)
    if (openCount === 0 && can('settings')) {
      const deleteButton = makeElement('button', 'mini-button', 'Delete zone');
      deleteButton.type = 'button';
      deleteButton.addEventListener('click', function () { deleteZone(zone.id); });
      actions.appendChild(deleteButton);
    }
    left.appendChild(actions);
    head.appendChild(left);
    head.appendChild(makeElement('span', 'zone-meta', zone.tables.length + ' tables \u00b7 ' + openCount + ' open'));
    section.appendChild(head);

    const grid = makeElement('div', 'zone-tables');
    matches.forEach(function (table) {
      grid.appendChild(createTable(table));
    });

    // Duara la "+" mwishoni mwa meza: kubonyeza kunaongeza meza mpya (halionyeshwi wakati wa filter/search)
    if (!isFiltering && can('settings')) {
      const addCircle = makeElement('button', 'table-add');
      addCircle.type = 'button';
      addCircle.appendChild(makeElement('span', 'table-add-plus', '+'));
      addCircle.appendChild(makeElement('small', '', 'Add table'));
      addCircle.addEventListener('click', function () { openTableModal(zone.id); });
      grid.appendChild(addCircle);
    }
    section.appendChild(grid);
    container.appendChild(section);
  });

  if (container.children.length === 0) {
    container.appendChild(makeElement('p', 'empty-note', 'No tables match your search.'));
  }
  updateCounts();
}

// ---------- KANDA MPYA ----------

function openZoneModal() {
  document.getElementById('zone-form').reset();
  openModal('zone-modal');
  document.getElementById('zone-name').focus();
}

// Tengeneza kanda mpya yenye meza T01, T02, ... kulingana na idadi
function createZone(name, prefix, count) {
  const tables = [];
  for (let i = 1; i <= count; i++) {
    tables.push({ id: makeId(), name: prefix + padNumber(i), orderId: null });
  }
  appData.zones.push({ id: makeId(), name: name, prefix: prefix, tables: tables });
  logAction('settings', 'Zone created', name + ', ' + count + ' tables');
  saveData();
  renderTables();
}

// Futa kanda zima (baada ya kuthibitisha)
function deleteZone(zoneId) {
  const zone = appData.zones.find(function (item) { return item.id === zoneId; });
  if (zone && window.confirm('Delete zone "' + zone.name + '" and its ' + zone.tables.length + ' tables?')) {
    moveToTrash('zone', 'Zone: ' + zone.name + ' (' + zone.tables.length + ' tables)', zone, {});
    appData.zones = appData.zones.filter(function (item) { return item.id !== zoneId; });
    logAction('delete', 'Zone deleted', zone.name + ', ' + zone.tables.length + ' tables');
    saveData();
    renderTables();
  }
}

// ---------- KUONGEZA MEZA ----------

// Jina linalofuata la meza kwenye kanda (T05 kama ya mwisho ni T04)
function nextTableName(zone) {
  const prefix = zone.prefix || 'T';
  let highest = 0;
  zone.tables.forEach(function (table) {
    const match = table.name.match(/(\d+)$/);
    if (match) {
      highest = Math.max(highest, Number(match[1]));
    }
  });
  return prefix + padNumber(highest + 1);
}

// Je, jina hili tayari lipo kwenye kanda?
function tableNameExists(zone, name) {
  return zone.tables.some(function (table) {
    return table.name.toLowerCase() === name.toLowerCase();
  });
}

// Fungua dirisha la kuongeza meza (zoneId = kanda itakayochaguliwa mwanzoni)
function openTableModal(zoneId) {
  // Kama hakuna kanda hata moja, tengeneza kanda kwanza
  if (appData.zones.length === 0) {
    openZoneModal();
    return;
  }

  // Jaza orodha ya kanda
  const select = document.getElementById('table-zone');
  select.innerHTML = '';
  appData.zones.forEach(function (zone) {
    const option = makeElement('option', '', zone.name);
    option.value = zone.id;
    select.appendChild(option);
  });
  select.value = zoneId || appData.zones[0].id;

  const zone = appData.zones.find(function (item) { return item.id === select.value; });
  document.getElementById('table-qty').value = 1;
  document.getElementById('table-name').value = nextTableName(zone);
  showMessage('table-message', '');
  openModal('table-modal');
  document.getElementById('table-name').focus();
}

// Ongeza meza moja au zaidi. Inarudisha ujumbe wa kosa, au maandishi matupu kama kila kitu kiko sawa.
function addTables(zoneId, name, quantity) {
  const zone = appData.zones.find(function (item) { return item.id === zoneId; });

  if (zone.tables.length + quantity > 80) {
    return 'A zone can have at most 80 tables.';
  }

  if (quantity === 1) {
    // Meza moja: jina kamili, lisijirudie
    if (tableNameExists(zone, name)) {
      return 'A table named "' + name + '" already exists in this zone.';
    }
    zone.tables.push({ id: makeId(), name: name, orderId: null });
  } else {
    // Meza nyingi: ondoa namba za mwisho za jina kupata kiambishi (T05 -> T), kisha hesabu zinaendelea
    const prefix = name.replace(/\d+$/, '') || zone.prefix || 'T';
    let highest = 0;
    zone.tables.forEach(function (table) {
      if (table.name.toLowerCase().indexOf(prefix.toLowerCase()) === 0) {
        const match = table.name.match(/(\d+)$/);
        if (match) {
          highest = Math.max(highest, Number(match[1]));
        }
      }
    });
    for (let i = 1; i <= quantity; i++) {
      zone.tables.push({ id: makeId(), name: prefix + padNumber(highest + i), orderId: null });
    }
  }

  logAction('settings', 'Tables added', zone.name + ', ' + quantity + ' (' + name + ')');
  saveData();
  renderTables();
  return '';
}

// ---------- ODA YA TAKEAWAY AU DELIVERY ----------

function openOrderModal() {
  newOrderType = 'takeaway';
  newOrderChannel = 'store';
  document.getElementById('order-form').reset();
  document.querySelectorAll('[data-order-channel]').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.orderChannel === newOrderChannel);
  });
  document.querySelectorAll('[data-order-type]').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.orderType === newOrderType);
  });
  openModal('order-modal');
  document.getElementById('order-customer').focus();
}

// ---------- DRAWER (MAELEZO YA MEZA) ----------

// Chagua meza na ufungue drawer
function selectTable(tableId) {
  selectedTableId = tableId;
  renderTables();
  refreshDrawer();
  document.getElementById('drawer').classList.add('drawer-open');
  document.getElementById('drawer-backdrop').classList.add('drawer-open');
}

// Funga drawer
function closeDrawer() {
  selectedTableId = null;
  document.getElementById('drawer').classList.remove('drawer-open');
  document.getElementById('drawer-backdrop').classList.remove('drawer-open');
  if (document.body.dataset.view === 'tables') {
    renderTables();
  }
}

// Jaza drawer kwa maelezo ya meza iliyochaguliwa na uonyeshe vitufe vinavyohusika
function refreshDrawer() {
  const found = findTable(selectedTableId);
  if (!found) {
    return;
  }
  const order = tableOrder(found.table);
  const state = order ? orderState(order) : 'available';

  document.getElementById('drawer-zone').textContent = found.zone.name;
  document.getElementById('drawer-title').textContent = found.table.name;

  const statusNames = { available: 'Available', unpaid: 'Unpaid', confirm: 'To confirm' };
  const pill = document.getElementById('drawer-status');
  pill.textContent = statusNames[state];
  pill.className = 'status-pill pill-' + state;

  // Maelezo ya oda
  document.getElementById('drawer-details').hidden = !order;
  if (order) {
    const itemCount = order.lines.reduce(function (sum, line) { return sum + line.qty; }, 0);
    document.getElementById('d-order').textContent = '#' + order.number + (order.guests ? ' \u00b7 ' + order.guests + ' guests' : '');
    document.getElementById('d-items').textContent = itemCount;
    document.getElementById('d-kitchen').textContent = KITCHEN_NAMES[order.kitchen];
    document.getElementById('d-time').textContent = minutesSince(order.createdAt) + ' min';
    document.getElementById('d-total').textContent = money(orderTotals(order).total);
  }

  // Orodha ya meza zilizo wazi (kuhamishia oda)
  const moveSelect = document.getElementById('move-select');
  moveSelect.innerHTML = '';
  appData.zones.forEach(function (zone) {
    zone.tables.forEach(function (table) {
      if (!tableOrder(table)) {
        const option = makeElement('option', '', zone.name + ' \u00b7 ' + table.name);
        option.value = table.id;
        moveSelect.appendChild(option);
      }
    });
  });
  const canMove = moveSelect.options.length > 0;

  // Vitufe: kila hali ina vitufe vyake
  document.getElementById('guests-field').hidden = !!order;
  document.getElementById('move-field').hidden = !order || !canMove;
  document.getElementById('action-start').hidden = !!order;           // meza wazi: Start order
  document.getElementById('action-delete').hidden = !!order || !can('settings');          // meza wazi: Delete table
  document.getElementById('action-open-order').hidden = !order;       // ina oda: Open order
  document.getElementById('action-move').hidden = !order || !canMove; // ina oda: Move order
  document.getElementById('action-cancel').hidden = !order || !can('void');           // ina oda: Cancel order
}

// Vitendo vya drawer
function runTableAction(action) {
  const found = findTable(selectedTableId);
  if (!found) {
    return;
  }
  const order = tableOrder(found.table);

  if (action === 'start') {
    const guests = Math.max(1, Number(document.getElementById('drawer-guests').value) || 1);
    const newOrder = createOrder('dine-in', found.table.id, { guests: guests });
    closeDrawer();
    openTicket(newOrder.id);
  } else if (action === 'open-order' && order) {
    closeDrawer();
    openTicket(order.id);
  } else if (action === 'move' && order) {
    moveOrder(order, document.getElementById('move-select').value);
    selectedTableId = order.tableId;   // drawer inaonyesha meza mpya
    renderTables();
    refreshDrawer();
    showToast('Order moved to ' + order.tableName);
  } else if (action === 'cancel' && order) {
    if (window.confirm('Cancel order #' + order.number + '? Its items will be discarded.')) {
      cancelOrder(order);
      refreshDrawer();
      renderTables();
    }
  } else if (action === 'delete' && !order) {
    moveToTrash('table', 'Table: ' + found.zone.name + ' / ' + found.table.name, found.table, { zoneId: found.zone.id });
    found.zone.tables = found.zone.tables.filter(function (table) { return table.id !== found.table.id; });
    logAction('delete', 'Table deleted', found.zone.name + ' / ' + found.table.name);
    saveData();
    closeDrawer();
  }
}

// Unganisha vitufe vyote vya ukurasa wa Tables (inafanyika mara moja tu)
function setupTables() {
  // Chips za filter (All / Available / To Confirm / Unpaid)
  const chips = document.querySelectorAll('#view-tables .chip');
  chips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      filterStatus = chip.dataset.filter;
      chips.forEach(function (other) {
        other.classList.toggle('chip-active', other === chip);
      });
      renderTables();
    });
  });

  // Kutafuta meza au oda kwa jina
  document.getElementById('search-input').addEventListener('input', function (event) {
    searchText = event.target.value.trim().toLowerCase();
    renderTables();
  });

  // Kubadilisha ukubwa wa meza
  const sizeToggle = document.getElementById('size-toggle');
  sizeToggle.addEventListener('click', function () {
    const isLarge = document.getElementById('zones').classList.toggle('large-tables');
    sizeToggle.textContent = isLarge ? 'Smaller tables' : 'Bigger tables';
  });

  // Dirisha la kanda mpya
  document.getElementById('add-zone-button').addEventListener('click', openZoneModal);
  document.getElementById('zone-cancel').addEventListener('click', function () { closeModal('zone-modal'); });
  document.getElementById('zone-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('zone-name').value.trim();
    const prefix = document.getElementById('zone-prefix').value.trim().toUpperCase();
    const count = Math.min(40, Math.max(1, Number(document.getElementById('zone-count').value) || 1));
    if (name !== '' && prefix !== '') {
      createZone(name, prefix, count);
      closeModal('zone-modal');
    }
  });

  // Dirisha la kuongeza meza
  document.getElementById('add-table-button').addEventListener('click', function () { openTableModal(); });
  document.getElementById('table-cancel').addEventListener('click', function () { closeModal('table-modal'); });
  document.getElementById('table-zone').addEventListener('change', function () {
    // Kanda ikibadilishwa, pendekeza jina linalofuata la kanda hiyo
    const zone = appData.zones.find(function (item) { return item.id === document.getElementById('table-zone').value; });
    document.getElementById('table-name').value = nextTableName(zone);
  });
  document.getElementById('table-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const zoneId = document.getElementById('table-zone').value;
    const name = document.getElementById('table-name').value.trim();
    const quantity = Math.min(20, Math.max(1, Number(document.getElementById('table-qty').value) || 1));
    if (name === '') {
      showMessage('table-message', 'Please enter a table name.');
      return;
    }
    const error = addTables(zoneId, name, quantity);
    if (error) {
      showMessage('table-message', error);   // mfano: jina limekwisha kutumika
    } else {
      closeModal('table-modal');
    }
  });

  // Dirisha la oda ya takeaway / delivery
  document.getElementById('new-order-button').addEventListener('click', openOrderModal);
  document.getElementById('order-cancel').addEventListener('click', function () { closeModal('order-modal'); });
  document.querySelectorAll('[data-order-type]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      newOrderType = chip.dataset.orderType;
      document.querySelectorAll('[data-order-type]').forEach(function (other) {
        other.classList.toggle('chip-active', other === chip);
      });
    });
  });
  document.querySelectorAll('[data-order-channel]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      newOrderChannel = chip.dataset.orderChannel;
      document.querySelectorAll('[data-order-channel]').forEach(function (other) {
        other.classList.toggle('chip-active', other === chip);
      });
    });
  });
  document.getElementById('order-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const order = createOrder(newOrderType, null, { customer: document.getElementById('order-customer').value.trim(), channel: newOrderChannel });
    closeModal('order-modal');
    openTicket(order.id);
  });

  // Vitufe vya drawer
  [['start', 'action-start'], ['open-order', 'action-open-order'], ['move', 'action-move'],
   ['cancel', 'action-cancel'], ['delete', 'action-delete']].forEach(function (pair) {
    document.getElementById(pair[1]).addEventListener('click', function () { runTableAction(pair[0]); });
  });

  // Kufunga drawer: kitufe cha x au kubonyeza nje
  document.getElementById('drawer-close').addEventListener('click', closeDrawer);
  document.getElementById('drawer-backdrop').addEventListener('click', closeDrawer);
}


/* =====================================================
   HII NI TICKET (KUCHUKUA ODA)
   Menu iko kushoto, oda ya sasa iko kulia. Mtiririko:
   chagua vitu -> "Send to kitchen" -> mteja anakula -> "Pay" -> risiti.
   ===================================================== */

let activeCategory = 'all';      // all | other | id ya kategoria
let menuSearch = '';             // maandishi ya kutafuta kwenye menu
let discountType = 'percent';    // percent | amount
let payMethod = 'cash';          // cash | mobile | card
let receiptGoesToTables = false; // risiti ikifungwa, rudi Tables?

// Fungua oda kwenye ukurasa wa Ticket
function openTicket(orderId) {
  currentOrderId = orderId;
  activeCategory = 'all';
  menuSearch = '';
  document.getElementById('menu-search').value = '';
  window.location.hash = '#ticket';
}

// Je, kategoria hii bado ipo?
function categoryExists(categoryId) {
  return appData.categories.some(function (category) { return category.id === categoryId; });
}

// Chora ukurasa mzima wa Ticket
function renderTicket() {
  const order = getOrder(currentOrderId);
  if (!order) {
    return;
  }
  document.getElementById('ticket-kicker').textContent =
    TYPE_NAMES[order.type] + (order.guests ? ' \u00b7 ' + order.guests + ' guests' : '');
  document.getElementById('ticket-title').textContent = orderTitle(order);
  document.getElementById('ticket-number').textContent = '#' + order.number;

  const pill = document.getElementById('ticket-status');
  pill.textContent = order.kitchen === 'none' ? 'Not sent' : KITCHEN_NAMES[order.kitchen];
  pill.className = 'status-pill pill-' + orderState(order);

  renderCategoryTabs();
  renderMenuGrid(order);
  renderLines(order);
  renderTotals(order);
}

// Vichupo vya kategoria (All, Drinks, ...)
function renderCategoryTabs() {
  const tabs = document.getElementById('category-tabs');
  tabs.innerHTML = '';
  if (appData.items.length === 0) {
    return;
  }

  const list = [{ id: 'all', name: 'All' }].concat(appData.categories);
  const hasOther = appData.items.some(function (item) { return !categoryExists(item.categoryId); });
  if (hasOther && appData.categories.length > 0) {
    list.push({ id: 'other', name: 'Other' });
  }

  list.forEach(function (category) {
    const chip = makeElement('button', 'chip' + (category.id === activeCategory ? ' chip-active' : ''), category.name);
    chip.type = 'button';
    chip.addEventListener('click', function () {
      activeCategory = category.id;
      renderCategoryTabs();
      renderMenuGrid(getOrder(currentOrderId));
    });
    tabs.appendChild(chip);
  });
}

// Gridi ya vitu vya menu
function renderMenuGrid(order) {
  const grid = document.getElementById('menu-grid');
  grid.innerHTML = '';

  // Menu tupu: elekeza Settings
  if (appData.items.length === 0) {
    const empty = makeElement('div', 'menu-empty');
    empty.appendChild(makeElement('p', '', 'Your menu is empty. Add items in Settings, or use "+ Custom item" for a one-off sale.'));
    const link = makeElement('a', 'add-zone', 'Add menu items');
    link.href = '#settings';
    empty.appendChild(link);
    grid.appendChild(empty);
    return;
  }

  const items = appData.items.filter(function (item) {
    let inCategory = activeCategory === 'all' || item.categoryId === activeCategory;
    if (activeCategory === 'other') {
      inCategory = !categoryExists(item.categoryId);
    }
    return inCategory && item.name.toLowerCase().includes(menuSearch);
  });

  if (items.length === 0) {
    grid.appendChild(makeElement('p', 'menu-empty', 'No items match.'));
    return;
  }

  items.forEach(function (item) {
    const card = makeElement('button', 'menu-item' + (item.available ? '' : ' sold-out'));
    card.type = 'button';
    card.disabled = !item.available;
    if (itemImages[item.id]) {
      const photo = makeElement('img', 'menu-item-photo');
      photo.src = itemImages[item.id];
      photo.alt = item.name;
      card.appendChild(photo);
    }
    card.appendChild(makeElement('span', 'menu-item-name', item.name));
    card.appendChild(makeElement('span', 'menu-item-price', item.available ? money(item.price) : 'Sold out'));
    card.addEventListener('click', function () {
      const category = appData.categories.find(function (entry) { return entry.id === item.categoryId; });
      addLine(order, item.id, item.name, item.price, category ? category.name : 'No category');
    });
    grid.appendChild(card);
  });
}

// Ongeza kitu kwenye oda (kikiwepo kikiwa bado hakijatumwa, ongeza idadi tu)
function addLine(order, itemId, name, price, categoryName) {
  // Kitu kile kile ambacho hakijatumwa na hakina mabadiliko kinaongezwa idadi tu
  const existing = order.lines.find(function (line) {
    return !line.sent && itemId !== null && line.itemId === itemId && !line.note &&
           !(line.addons && line.addons.length) && !(line.modifiers && line.modifiers.length);
  });
  if (existing) {
    existing.qty++;
  } else {
    // categoryName inahifadhiwa kwenye mstari ili ripoti ibaki sahihi hata kategoria ikibadilishwa baadaye
    order.lines.push({ id: makeId(), itemId: itemId, name: name, price: price, qty: 1, note: '', sent: false,
                       addons: [], modifiers: [], categoryName: categoryName || 'No category' });
  }
  saveData();
  renderTicket();
}

// Mstari mmoja wa oda
function createLine(order, line) {
  const row = makeElement('div', 'line');

  const top = makeElement('div', 'line-top');
  const info = makeElement('div');
  info.appendChild(makeElement('div', 'line-name', line.name));
  if (line.addons && line.addons.length) {
    info.appendChild(makeElement('div', 'line-extra', line.addons.map(function (addon) {
      return '+ ' + addon.name + ' (' + money(addon.price) + ')';
    }).join(', ')));
  }
  if (line.modifiers && line.modifiers.length) {
    info.appendChild(makeElement('div', 'line-extra', line.modifiers.map(function (modifier) { return modifier.name; }).join(', ')));
  }
  if (line.note) {
    info.appendChild(makeElement('div', 'line-note', line.note));
  }
  if (!line.sent) {
    info.appendChild(makeElement('span', 'line-tag', 'NEW'));
  }
  top.appendChild(info);
  top.appendChild(makeElement('div', 'line-price', money(lineTotal(line))));
  row.appendChild(top);

  const bottom = makeElement('div', 'line-bottom');

  if (!line.sent) {
    // Kitu ambacho hakijatumwa jikoni: kinaweza kubadilishwa kwa uhuru
    const stepper = makeElement('div', 'stepper');
    const minus = makeElement('button', '', '\u2212');
    minus.type = 'button';
    minus.addEventListener('click', function () { changeQuantity(order, line, -1); });
    const plus = makeElement('button', '', '+');
    plus.type = 'button';
    plus.addEventListener('click', function () { changeQuantity(order, line, 1); });
    stepper.appendChild(minus);
    stepper.appendChild(makeElement('span', '', String(line.qty)));
    stepper.appendChild(plus);
    bottom.appendChild(stepper);

    const noteButton = makeElement('button', 'icon-button', line.note ? 'Edit note' : 'Add note');
    noteButton.type = 'button';
    noteButton.addEventListener('click', function () {
      const note = window.prompt('Note for ' + line.name + ' (e.g. no onions)', line.note);
      if (note !== null) {
        line.note = note.trim();
        saveData();
        renderTicket();
      }
    });
    bottom.appendChild(noteButton);

    // Add-ons na modifiers (zinaonekana tu kama umezitengeneza kwenye Settings > Menu)
    if (appData.addons.length > 0 || appData.modifiers.length > 0) {
      const customize = makeElement('button', 'icon-button', 'Customize');
      customize.type = 'button';
      customize.addEventListener('click', function () { openLineModal(line); });
      bottom.appendChild(customize);
    }
  } else {
    // Kitu kilichotumwa jikoni: kukiondoa ni "void" na kinaandikwa kwenye logi
    bottom.appendChild(makeElement('span', '', line.qty + ' \u00d7 sent'));
    const voidButton = makeElement('button', 'icon-button', 'Void');
    voidButton.type = 'button';
    voidButton.addEventListener('click', function () {
      if (window.confirm('Void ' + line.qty + ' \u00d7 ' + line.name + '? It was already sent to the kitchen.')) {
        logAction('void', 'Item voided', orderRef(order) + ': ' + line.qty + ' x ' + line.name + ' = ' + money(lineTotal(line)));
        order.lines = order.lines.filter(function (other) { return other.id !== line.id; });
        saveData();
        renderTicket();
      }
    });
    if (can('void')) {
      bottom.appendChild(voidButton);
    }
  }

  row.appendChild(bottom);
  return row;
}

// Badilisha idadi (0 = ondoa kitu ambacho hakijatumwa)
function changeQuantity(order, line, change) {
  line.qty += change;
  if (line.qty <= 0) {
    order.lines = order.lines.filter(function (other) { return other.id !== line.id; });
  }
  saveData();
  renderTicket();
}

function renderLines(order) {
  const box = document.getElementById('ticket-lines');
  box.innerHTML = '';
  if (order.lines.length === 0) {
    box.appendChild(makeElement('p', 'ticket-empty', 'Tap items on the menu to add them.'));
    return;
  }
  order.lines.forEach(function (line) {
    box.appendChild(createLine(order, line));
  });
}

// Jumla zote na hali ya vitufe
function renderTotals(order) {
  const totals = orderTotals(order);
  const list = document.getElementById('ticket-totals');
  list.innerHTML = '';

  const addRow = function (label, value, className) {
    const row = makeElement('div', className || '');
    row.appendChild(makeElement('dt', '', label));
    row.appendChild(makeElement('dd', '', value));
    list.appendChild(row);
  };

  totalLines(order, totals).forEach(function (line) {
    addRow(line[0], line[1]);
  });
  addRow('Total', money(totals.total), 'total-row');
  if (orderPayments(order).length > 0) {
    addRow('Paid so far', money(paidSoFar(order)));
    addRow('Balance due', money(orderBalance(order)), 'balance-row');
  }

  // Vitufe: vinazimwa pale ambapo havina maana
  const unsent = order.lines.filter(function (line) { return !line.sent; }).length;
  const send = document.getElementById('send-button');
  send.disabled = unsent === 0;
  send.textContent = unsent > 0 ? 'Send to kitchen (' + unsent + ')' : 'Send to kitchen';
  const empty = order.lines.length === 0;
  document.getElementById('pay-button').disabled = empty || !can('pay');
  document.getElementById('bill-button').disabled = empty;
  document.getElementById('discount-button').disabled = empty || !appData.settings.discountEnabled || !can('discount');
  document.getElementById('cancel-order-button').hidden = !can('void');   // kufuta oda: ruhusa ya "void"
}

// Tuma vitu vipya jikoni
function sendToKitchen() {
  const order = getOrder(currentOrderId);
  const unsent = order.lines.filter(function (line) { return !line.sent; });
  if (unsent.length === 0) {
    return;
  }
  unsent.forEach(function (line) { line.sent = true; });
  order.kitchen = 'new';
  order.sentAt = Date.now();
  logAction('order', 'Sent to kitchen', orderRef(order) + ': ' + unsent.length + ' lines');
  saveData();
  showToast('Sent to kitchen');
  renderTicket();
}

// ---------- ADD-ONS NA MODIFIERS KWENYE MSTARI ----------

let editingLine = null;   // mstari unaobadilishwa kwenye dirisha

function openLineModal(line) {
  editingLine = line;
  document.getElementById('line-modal-title').textContent = line.name;
  const box = document.getElementById('line-options');
  box.innerHTML = '';

  // Safu moja ya kuchagua: kisanduku cha tiki, jina na (kwa add-on) bei
  const addRow = function (kind, entry, checked, extra) {
    const row = makeElement('label', 'option-row');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.checked = checked;
    input.dataset.kind = kind;
    input.dataset.id = entry.id;
    row.appendChild(input);
    row.appendChild(makeElement('span', '', entry.name));
    if (extra) {
      row.appendChild(makeElement('small', '', extra));
    }
    box.appendChild(row);
  };

  if (appData.addons.length > 0) {
    box.appendChild(makeElement('p', 'settings-label', 'Add-ons (charged for every unit)'));
    appData.addons.forEach(function (addon) {
      addRow('addon', addon, (line.addons || []).some(function (chosen) { return chosen.id === addon.id; }), '+' + money(addon.price));
    });
  }
  if (appData.modifiers.length > 0) {
    box.appendChild(makeElement('p', 'settings-label', 'Modifiers (free)'));
    appData.modifiers.forEach(function (modifier) {
      addRow('modifier', modifier, (line.modifiers || []).some(function (chosen) { return chosen.id === modifier.id; }), '');
    });
  }
  openModal('line-modal');
}

function saveLineOptions() {
  const line = editingLine;
  line.addons = [];
  line.modifiers = [];
  document.querySelectorAll('#line-options input:checked').forEach(function (input) {
    if (input.dataset.kind === 'addon') {
      const addon = appData.addons.find(function (entry) { return entry.id === input.dataset.id; });
      line.addons.push({ id: addon.id, name: addon.name, price: addon.price });     // bei ya wakati huu inahifadhiwa
    } else {
      const modifier = appData.modifiers.find(function (entry) { return entry.id === input.dataset.id; });
      line.modifiers.push({ id: modifier.id, name: modifier.name });
    }
  });
  saveData();
  closeModal('line-modal');
  renderTicket();
}

// ---------- PUNGUZO ----------

function openDiscountModal() {
  const order = getOrder(currentOrderId);
  const settings = appData.settings;
  discountType = order.discount ? order.discount.type : 'percent';
  document.getElementById('discount-value').value = order.discount ? order.discount.value : '';
  showMessage('discount-message', '');
  refreshDiscountChips();

  // Punguzo maalum (Settings > Payment settings > Special discount setting): kubonyeza mara moja
  const specials = settings.specialDiscounts.filter(function (special) { return special.enabled; });
  document.getElementById('special-box').hidden = specials.length === 0;
  const specialBox = document.getElementById('special-buttons');
  specialBox.innerHTML = '';
  specials.forEach(function (special) {
    const text = special.name + ' (' + (special.type === 'percent' ? special.value + '%' : money(special.value)) + ')';
    const chip = makeElement('button', 'chip', text);
    chip.type = 'button';
    chip.addEventListener('click', function () {
      requestDiscount(special.type, special.value, special.name);
    });
    specialBox.appendChild(chip);
  });

  // Vitufe vya haraka (mfano 5%, 10%)
  const presetBox = document.getElementById('preset-buttons');
  presetBox.innerHTML = '';
  settings.discountPresets.forEach(function (percent) {
    const chip = makeElement('button', 'chip', percent + '%');
    chip.type = 'button';
    chip.addEventListener('click', function () {
      discountType = 'percent';
      document.getElementById('discount-value').value = percent;
      refreshDiscountChips();
    });
    presetBox.appendChild(chip);
  });

  openModal('discount-modal');
  document.getElementById('discount-value').focus();
}

// Onyesha chip ya aina ya punguzo (percent/amount) iliyochaguliwa
function refreshDiscountChips() {
  document.querySelectorAll('[data-discount-type]').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.discountType === discountType);
  });
}

// Ombi la punguzo: likizidi kikomo kilichowekwa Settings, linahitaji password
function requestDiscount(type, value, label) {
  const order = getOrder(currentOrderId);
  let subtotal = 0;
  order.lines.forEach(function (line) { subtotal += lineTotal(line); });
  const percent = type === 'percent' ? value : (subtotal > 0 ? value / subtotal * 100 : 100);
  const limit = Number(appData.settings.discountLimit);

  if (percent > limit) {
    closeModal('discount-modal');
    askPassword('This discount is above ' + limit + '%. Confirm your password to give it.', function () {
      setDiscount(order, type, value, label);
    });
    return;
  }
  setDiscount(order, type, value, label);
}

function setDiscount(order, type, value, label) {
  order.discount = { type: type, value: type === 'percent' ? Math.min(100, value) : value, label: label || '' };
  logAction('money', 'Discount applied', orderRef(order) + ': ' + (label ? label + ' ' : '') +
            (type === 'percent' ? order.discount.value + '%' : money(value)));
  saveData();
  closeModal('discount-modal');
  renderTicket();
}

function applyDiscount(remove) {
  const order = getOrder(currentOrderId);
  const value = Number(document.getElementById('discount-value').value) || 0;

  if (remove || value <= 0) {
    if (order.discount) {
      logAction('money', 'Discount removed', orderRef(order));
    }
    order.discount = null;
    saveData();
    closeModal('discount-modal');
    renderTicket();
    return;
  }
  requestDiscount(discountType, value, '');
}

// ---------- KITU CHA PEKEE (CUSTOM ITEM) ----------

function addCustomItem() {
  const name = document.getElementById('custom-name').value.trim();
  const price = Number(document.getElementById('custom-price').value);
  if (name === '' || !(price >= 0)) {
    return;
  }
  const order = getOrder(currentOrderId);
  logAction('order', 'Custom item added', orderRef(order) + ': ' + name + ' ' + money(price));
  closeModal('custom-modal');
  addLine(order, null, name, price, 'Custom items');
}

// ---------- MALIPO ----------

// Njia za malipo zilizowashwa (Settings > Payment settings > Payment methods)
function enabledMethods() {
  return appData.settings.paymentMethods.filter(function (method) { return method.enabled; });
}

function openPaymentModal() {
  const order = getOrder(currentOrderId);
  const paid = paidSoFar(order);
  const balance = orderBalance(order);
  payMethod = enabledMethods()[0].id;
  document.getElementById('pay-total').textContent = 'Pay ' + money(balance);
  document.getElementById('pay-paid-note').textContent = paid > 0
    ? 'Already paid ' + money(paid) + ' of ' + money(Math.round(orderTotals(order).total)) + '.' : '';
  document.getElementById('pay-now').value = balance;
  document.getElementById('pay-received').value = '';
  renderMethodChips();
  openModal('payment-modal');
}

// Chora vitufe vya njia za malipo; chenji inaonekana kwa njia za cash tu
function renderMethodChips() {
  const box = document.getElementById('method-chips');
  box.innerHTML = '';
  enabledMethods().forEach(function (method) {
    const chip = makeElement('button', 'chip' + (method.id === payMethod ? ' chip-active' : ''), method.name);
    chip.type = 'button';
    chip.addEventListener('click', function () {
      payMethod = method.id;
      renderMethodChips();
    });
    box.appendChild(chip);
  });
  document.getElementById('cash-box').hidden = !methodById(payMethod).isCash;
  updateChange();
}

// Chenji = pesa alizoleta mteja - kiasi anacholipa sasa
function updateChange() {
  const amount = Number(document.getElementById('pay-now').value) || 0;
  const received = Number(document.getElementById('pay-received').value) || 0;
  document.getElementById('pay-change').textContent = money(received > amount ? received - amount : 0);
}

// Thibitisha malipo. Ukilipa kidogo kuliko deni, oda inabaki wazi (split); ukimaliza deni, oda inafungwa na risiti inaonyeshwa.
function confirmPayment() {
  const order = getOrder(currentOrderId);
  const totals = orderTotals(order);
  const method = methodById(payMethod);
  const balance = orderBalance(order);
  const amount = Math.round(Number(document.getElementById('pay-now').value));

  if (balance > 0) {
    if (!(amount > 0)) {
      showToast('Enter the amount to pay');
      return;
    }
    if (amount > balance) {
      showToast('Amount is more than the balance (' + money(balance) + ')');
      return;
    }
  }
  if (order.lines.some(function (line) { return !line.sent; }) && amount >= balance &&
      !window.confirm('Some items were not sent to the kitchen. Take payment anyway?')) {
    return;
  }

  // Rekodi malipo haya (hata kama ni ya sehemu tu)
  if (balance > 0 || orderPayments(order).length === 0) {
    const paying = balance > 0 ? amount : 0;
    let received = paying;
    let change = 0;
    if (method.isCash && document.getElementById('pay-received').value !== '') {
      received = Number(document.getElementById('pay-received').value);
      if (received < paying) {
        showToast('Amount received is less than the amount to pay');
        return;
      }
      change = received - paying;
    }
    order.payments = order.payments || [];
    order.payments.push({ id: makeId(), method: method.id, methodName: method.name, isCash: method.isCash,
                          amount: paying, received: received, change: change, time: Date.now(), by: currentUser });
    logAction('money', paying < balance ? 'Partial payment received' : 'Payment received',
              orderRef(order) + ': ' + money(paying) + ' by ' + method.name + (paying < balance ? ', balance ' + money(balance - paying) : ''));

    // Malipo ya sehemu: oda inabaki wazi
    if (paying < balance) {
      saveData();
      closeModal('payment-modal');
      showToast('Paid ' + money(paying) + '. Balance ' + money(balance - paying));
      renderTicket();
      return;
    }
  }

  // Deni limelipwa lote: funga oda
  const payments = orderPayments(order);
  order.status = 'paid';
  order.paidAt = Date.now();
  order.payment = payments[payments.length - 1];   // malipo ya mwisho (kwa uoanifu na oda za zamani)
  order.final = totals;                            // jumla zinahifadhiwa ili risiti ya baadaye isibadilike
  freeTable(order);
  saveData();
  closeModal('payment-modal');
  showReceipt(order, 'RECEIPT', true);
}

// ---------- RISITI ----------

function receiptRow(label, value, extraClass) {
  const row = makeElement('div', 'receipt-row' + (extraClass ? ' ' + extraClass : ''));
  row.appendChild(makeElement('span', '', label));
  row.appendChild(makeElement('span', '', value));
  return row;
}

// Jenga risiti ndani ya #receipt
function buildReceipt(order, title) {
  const settings = appData.settings;
  const totals = order.final || orderTotals(order);
  const box = document.getElementById('receipt');
  box.innerHTML = '';

  const store = settings.store;
  box.appendChild(makeElement('h3', '', settings.businessName || 'R-Sphere'));
  if (store.name && store.name !== settings.businessName) {
    box.appendChild(makeElement('p', '', store.name + (store.code ? ' (' + store.code + ')' : '')));
  } else if (store.code) {
    box.appendChild(makeElement('p', '', 'Store ' + store.code));
  }
  if (store.address) {
    box.appendChild(makeElement('p', '', store.address));
  }
  if (store.phone) {
    box.appendChild(makeElement('p', '', 'Tel: ' + store.phone));
  }
  if (settings.tin) {
    box.appendChild(makeElement('p', '', 'TIN: ' + settings.tin));
  }
  box.appendChild(makeElement('p', '', title + ' #' + order.number));
  let when;
  try {
    when = new Date(order.paidAt || Date.now()).toLocaleString('en-GB', { timeZone: store.timeZone });   // saa ya duka
  } catch (error) {
    when = new Date(order.paidAt || Date.now()).toLocaleString('en-GB');
  }
  box.appendChild(makeElement('p', '', when));
  box.appendChild(makeElement('p', '', orderTitle(order)));
  box.appendChild(makeElement('hr'));

  order.lines.forEach(function (line) {
    box.appendChild(receiptRow(line.qty + ' x ' + line.name, money(line.price * line.qty)));
    (line.addons || []).forEach(function (addon) {
      box.appendChild(receiptRow('   + ' + addon.name, money(addon.price * line.qty)));
    });
    if (line.modifiers && line.modifiers.length) {
      box.appendChild(makeElement('p', '', '(' + line.modifiers.map(function (modifier) { return modifier.name; }).join(', ') + ')'));
    }
    if (line.note) {
      box.appendChild(makeElement('p', '', '(' + line.note + ')'));
    }
  });

  box.appendChild(makeElement('hr'));
  totalLines(order, totals).forEach(function (line) {
    box.appendChild(receiptRow(line[0], line[1]));
  });
  box.appendChild(receiptRow('TOTAL', money(totals.total), 'receipt-total'));

  const payments = orderPayments(order);
  if (payments.length > 0) {
    box.appendChild(makeElement('hr'));
    payments.forEach(function (payment) {
      box.appendChild(receiptRow('Paid by ' + paymentName(payment), money(payment.amount)));
      if (paymentIsCash(payment) && payment.received > payment.amount) {
        box.appendChild(receiptRow('Received', money(payment.received)));
        box.appendChild(receiptRow('Change', money(payment.change)));
      }
    });
    if (order.status === 'open') {
      box.appendChild(receiptRow('Balance due', money(orderBalance(order)), 'receipt-total'));   // bili ya oda iliyogawanywa
    }
  }
  if (order.refunds && order.refunds.length > 0) {
    box.appendChild(makeElement('hr'));
    order.refunds.forEach(function (refund) {
      box.appendChild(receiptRow('Refund ' + formatTime(refund.time), '- ' + money(refund.amount)));
    });
  }

  box.appendChild(makeElement('hr'));
  box.appendChild(makeElement('p', '', settings.footer));
  box.appendChild(makeElement('p', '', 'Served by ' + order.owner));
  // Mstari huu unasema risiti si ya kodi (TRA). Unaweza kuuzima kwenye Settings > Business > Business details.
  if (settings.nonFiscal !== false) {
    box.appendChild(makeElement('p', '', 'Non-fiscal receipt'));
  }
}

// Onyesha risiti kwenye dirisha (goToTables = Done irudishe Tables)
function showReceipt(order, title, goToTables) {
  receiptGoesToTables = goToTables;
  buildReceipt(order, title);
  openModal('receipt-modal');
}

function closeReceipt() {
  closeModal('receipt-modal');
  if (receiptGoesToTables) {
    receiptGoesToTables = false;
    currentOrderId = null;
    window.location.hash = '#tables';
  }
}

// Unganisha vitufe vyote vya Ticket (inafanyika mara moja tu)
function setupTicket() {
  document.getElementById('ticket-back').addEventListener('click', function () { window.location.hash = '#tables'; });

  document.getElementById('menu-search').addEventListener('input', function (event) {
    menuSearch = event.target.value.trim().toLowerCase();
    renderMenuGrid(getOrder(currentOrderId));
  });

  document.getElementById('send-button').addEventListener('click', sendToKitchen);
  document.getElementById('bill-button').addEventListener('click', function () {
    showReceipt(getOrder(currentOrderId), 'BILL', false);
  });

  // Cancel order: oda inafutwa (inabaki kwenye logi na Records), meza inaachwa
  document.getElementById('cancel-order-button').addEventListener('click', function () {
    const order = getOrder(currentOrderId);
    if (window.confirm('Cancel order #' + order.number + '? Its items will be discarded.')) {
      cancelOrder(order);
      currentOrderId = null;
      window.location.hash = '#tables';
    }
  });

  // Dirisha la add-ons na modifiers
  document.getElementById('line-cancel').addEventListener('click', function () { closeModal('line-modal'); });
  document.getElementById('line-form').addEventListener('submit', function (event) {
    event.preventDefault();
    saveLineOptions();
  });

  // Custom item
  document.getElementById('custom-item-button').addEventListener('click', function () {
    document.getElementById('custom-form').reset();
    openModal('custom-modal');
    document.getElementById('custom-name').focus();
  });
  document.getElementById('custom-cancel').addEventListener('click', function () { closeModal('custom-modal'); });
  document.getElementById('custom-form').addEventListener('submit', function (event) {
    event.preventDefault();
    addCustomItem();
  });

  // Discount
  document.getElementById('discount-button').addEventListener('click', openDiscountModal);
  document.querySelectorAll('[data-discount-type]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      discountType = chip.dataset.discountType;
      document.querySelectorAll('[data-discount-type]').forEach(function (other) {
        other.classList.toggle('chip-active', other === chip);
      });
    });
  });
  document.getElementById('discount-form').addEventListener('submit', function (event) {
    event.preventDefault();
    applyDiscount(false);
  });
  document.getElementById('discount-remove').addEventListener('click', function () { applyDiscount(true); });

  // Payment
  document.getElementById('pay-button').addEventListener('click', openPaymentModal);
  document.getElementById('pay-cancel').addEventListener('click', function () { closeModal('payment-modal'); });
  document.getElementById('pay-received').addEventListener('input', updateChange);
  document.getElementById('pay-now').addEventListener('input', updateChange);
  document.getElementById('payment-form').addEventListener('submit', function (event) {
    event.preventDefault();
    confirmPayment();
  });

  // Receipt
  document.getElementById('receipt-print').addEventListener('click', function () { window.print(); });
  document.getElementById('receipt-close').addEventListener('click', closeReceipt);
}


/* =====================================================
   HII NI KITCHEN (JIKONI)
   Oda zilizotumwa zinapita: New -> Cooking -> Ready -> Served.
   ===================================================== */

function renderKitchen() {
  const board = document.getElementById('kitchen-board');
  board.innerHTML = '';

  const columns = [
    { key: 'new', title: 'New', next: 'preparing', button: 'Start cooking' },
    { key: 'preparing', title: 'Cooking', next: 'ready', button: 'Mark ready' },
    { key: 'ready', title: 'Ready', next: 'served', button: 'Mark served' }
  ];

  columns.forEach(function (column) {
    const orders = appData.orders
      .filter(function (order) { return order.status === 'open' && order.kitchen === column.key; })
      .sort(function (a, b) { return a.sentAt - b.sentAt; });   // iliyosubiri muda mrefu inaanza

    const box = makeElement('section', 'kitchen-column glass');
    const heading = makeElement('h2', '', column.title);
    heading.appendChild(makeElement('span', '', orders.length + ' orders'));
    box.appendChild(heading);

    if (orders.length === 0) {
      box.appendChild(makeElement('p', 'kitchen-empty', 'Nothing here'));
    }

    orders.forEach(function (order) {
      const card = makeElement('div', 'kitchen-card');
      const top = makeElement('div', 'kitchen-card-top');
      top.appendChild(makeElement('strong', '', '#' + order.number + ' \u00b7 ' + (order.type === 'dine-in' ? order.tableName : TYPE_NAMES[order.type])));
      top.appendChild(makeElement('small', '', minutesSince(order.sentAt) + ' min'));
      card.appendChild(top);

      // Vitu vilivyotumwa jikoni tu
      const list = makeElement('ul', 'kitchen-lines');
      order.lines.filter(function (line) { return line.sent; }).forEach(function (line) {
        const item = makeElement('li', '', line.qty + ' \u00d7 ' + line.name);
        (line.addons || []).forEach(function (addon) {
          item.appendChild(makeElement('em', '', '+ ' + addon.name));
        });
        (line.modifiers || []).forEach(function (modifier) {
          item.appendChild(makeElement('em', '', modifier.name));
        });
        if (line.note) {
          item.appendChild(makeElement('em', '', line.note));
        }
        list.appendChild(item);
      });
      card.appendChild(list);

      const button = makeElement('button', 'action action-main', column.button);
      button.type = 'button';
      button.addEventListener('click', function () {
        order.kitchen = column.next;
        saveData();
        renderKitchen();
      });
      card.appendChild(button);
      box.appendChild(card);
    });

    board.appendChild(box);
  });
}


/* =====================================================
   HII NI ORDER RECORD (HISTORIA YA ODA NA VICHUJIO VYA WAKATI WOWOTE)
   Ukurasa wake mwenyewe (kitufe cha nje cha dashboard), si sehemu ya Order.
   Unaweza kuchuja kwa kipindi cha haraka, tarehe yoyote (From/To),
   njia ya malipo, hali na kutafuta; kisha kupakua CSV.
   ===================================================== */

// Vichujio vya mwanzo: leo, oda zilizolipwa
const RECORDS_DEFAULTS = { period: 'today', from: '', to: '', method: 'all', status: 'paid', search: '' };
let recordsFilter = Object.assign({}, RECORDS_DEFAULTS);

// Tarehe kwa muundo wa kisanduku cha tarehe: 2026-12-01
function toDateValue(date) {
  return date.getFullYear() + '-' + padNumber(date.getMonth() + 1) + '-' + padNumber(date.getDate());
}

// Tarehe na saa pamoja na mwaka
function formatFullTime(time) {
  return new Date(time).toLocaleString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

// Tarehe za From/To za kipindi cha haraka (today, yesterday, week, month); "all" = tarehe tupu
function periodDates(period) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  let from = '';
  let to = '';

  if (period === 'today') {
    from = to = toDateValue(today);
  } else if (period === 'yesterday') {
    const yesterday = new Date(today);
    yesterday.setDate(yesterday.getDate() - 1);
    from = to = toDateValue(yesterday);
  } else if (period === 'week') {
    const monday = new Date(today);
    monday.setDate(monday.getDate() - (today.getDay() + 6) % 7);   // wiki inaanza Jumatatu
    from = toDateValue(monday);
    to = toDateValue(today);
  } else if (period === 'month') {
    from = toDateValue(new Date(today.getFullYear(), today.getMonth(), 1));
    to = toDateValue(today);
  }
  return { from: from, to: to };
}

// Muda wa mwanzo na mwisho (millisekunde) wa kichujio chenye from/to
function filterBounds(filter) {
  return {
    start: filter.from ? new Date(filter.from + 'T00:00:00').getTime() : 0,
    end: filter.to ? new Date(filter.to + 'T23:59:59.999').getTime() : Infinity
  };
}

// Chagua kipindi cha haraka kwenye Order Record
function applyPeriod(period) {
  const dates = periodDates(period);
  recordsFilter.period = period;
  recordsFilter.from = dates.from;
  recordsFilter.to = dates.to;
}

// Inaitwa kila Order Record inapofunguka (vipindi vya haraka vinasasishwa, mfano "Today" baada ya usiku wa manane)
function enterRecords() {
  if (recordsFilter.period !== 'custom') {
    applyPeriod(recordsFilter.period);
  }
  renderRecords();
}

// Oda zinazolingana na vichujio vyote: { paid, cancelled, rows }
function getRecordData() {
  const filter = recordsFilter;
  const bounds = filterBounds(filter);
  const start = bounds.start;
  const end = bounds.end;
  const text = filter.search.trim().toLowerCase();

  const matchesText = function (order) {
    return text === '' || ('#' + order.number + ' ' + orderTitle(order)).toLowerCase().includes(text);
  };

  const paid = appData.orders.filter(function (order) {
    return order.status === 'paid' && order.paidAt >= start && order.paidAt <= end && matchesText(order) &&
           (filter.method === 'all' || orderPayments(order).some(function (payment) { return payment.method === filter.method; }));
  });
  // Oda zilizofutwa hazina njia ya malipo, kwa hiyo hazionyeshwi ukichuja kwa njia ya malipo
  const cancelled = filter.method !== 'all' ? [] : appData.orders.filter(function (order) {
    return order.status === 'cancelled' && order.cancelledAt >= start && order.cancelledAt <= end && matchesText(order);
  });

  let rows = [];
  if (filter.status === 'paid' || filter.status === 'all') { rows = rows.concat(paid); }
  if (filter.status === 'cancelled' || filter.status === 'all') { rows = rows.concat(cancelled); }
  rows.sort(function (a, b) { return (b.paidAt || b.cancelledAt) - (a.paidAt || a.cancelledAt); });   // mpya juu

  return { paid: paid, cancelled: cancelled, rows: rows };
}

// Maelezo ya kipindi kilichochaguliwa (mfano "01 Dec 2026 to 07 Dec 2026")
function recordsRangeText() {
  const show = function (value) {
    return new Date(value + 'T00:00:00').toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
  };
  if (!recordsFilter.from && !recordsFilter.to) {
    return 'All time';
  }
  if (recordsFilter.from && recordsFilter.from === recordsFilter.to) {
    return show(recordsFilter.from);
  }
  return (recordsFilter.from ? show(recordsFilter.from) : 'The beginning') + ' to ' + (recordsFilter.to ? show(recordsFilter.to) : 'now');
}

function renderRecords() {
  // Orodha ya njia za malipo kwenye kichujio (kutoka Settings)
  const methodSelect = document.getElementById('records-method');
  methodSelect.innerHTML = '';
  methodSelect.appendChild(makeElement('option', '', 'All methods')).value = 'all';
  appData.settings.paymentMethods.forEach(function (method) {
    methodSelect.appendChild(makeElement('option', '', method.name)).value = method.id;
  });

  // Sawazisha vichujio vilivyoonyeshwa na hali ya sasa
  document.querySelectorAll('#period-chips .chip').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.period === recordsFilter.period);
  });
  document.getElementById('records-from').value = recordsFilter.from;
  document.getElementById('records-to').value = recordsFilter.to;
  document.getElementById('records-method').value = recordsFilter.method;
  document.getElementById('records-status').value = recordsFilter.status;
  const search = document.getElementById('records-search');
  if (search.value !== recordsFilter.search) {
    search.value = recordsFilter.search;   // usiguse kisanduku mtu anapoandika
  }

  const data = getRecordData();

  // Muhtasari: idadi ya oda, mauzo na malipo kwa kila njia ya malipo
  const byMethod = {};
  const names = {};
  let sales = 0;
  let refunds = 0;
  data.paid.forEach(function (order) {
    sales += order.final.total;
    refunds += refundedAmount(order);
    orderPayments(order).forEach(function (payment) {
      byMethod[payment.method] = (byMethod[payment.method] || 0) + payment.amount;
      names[payment.method] = paymentName(payment);
    });
  });

  const cards = [['Orders paid', String(data.paid.length)], ['Sales', money(sales)]];
  appData.settings.paymentMethods.forEach(function (method) {
    cards.push([method.name, money(byMethod[method.id] || 0)]);
    delete names[method.id];
  });
  Object.keys(names).forEach(function (id) {
    cards.push([names[id], money(byMethod[id])]);          // njia iliyotumika zamani lakini haipo tena
  });
  cards.push(['Refunded', money(refunds)]);
  cards.push(['Cancelled', String(data.cancelled.length)]);

  const summary = document.getElementById('records-summary');
  summary.innerHTML = '';
  cards.forEach(function (pair) {
    const card = makeElement('div', 'summary-card');
    card.appendChild(makeElement('small', '', pair[0]));
    card.appendChild(makeElement('strong', '', pair[1]));
    summary.appendChild(card);
  });

  document.getElementById('records-count').textContent =
    countText(data.rows.length, 'order', 'orders') + ' \u00b7 ' + recordsRangeText();

  // Orodha ya oda
  const box = document.getElementById('records-list');
  box.innerHTML = '';
  if (data.rows.length === 0) {
    box.appendChild(makeElement('p', 'records-empty', 'No orders match these filters.'));
    return;
  }

  const table = makeElement('table', 'records-table');
  const headRow = makeElement('tr');
  ['Order', 'Where', 'Items', 'Total', 'Status', 'Time', ''].forEach(function (title) {
    headRow.appendChild(makeElement('th', '', title));
  });
  table.appendChild(headRow);

  data.rows.forEach(function (order) {
    const isPaid = order.status === 'paid';
    const row = makeElement('tr');
    const count = order.lines.reduce(function (sum, line) { return sum + line.qty; }, 0);
    const total = isPaid ? order.final.total : orderTotals(order).total;
    [['#' + order.number], [orderTitle(order)], [String(count)], [money(total)],
     [isPaid ? paymentSummary(order) + (refundedAmount(order) > 0 ? ' (refunded ' + money(refundedAmount(order)) + ')' : '') : 'Cancelled'],
     [formatFullTime(isPaid ? order.paidAt : order.cancelledAt)]].forEach(function (cell) {
      row.appendChild(makeElement('td', '', cell[0]));
    });

    const last = makeElement('td');
    if (isPaid) {
      const button = makeElement('button', 'mini-button', 'Receipt');
      button.type = 'button';
      button.addEventListener('click', function () {
        logAction('money', 'Receipt reprinted', orderRef(order));   // kuchapisha upya kunaandikwa kwenye logi
        showReceipt(order, 'COPY OF RECEIPT', false);
      });
      last.appendChild(button);

      // Refund: kwa wenye ruhusa ya "void" tu
      if (can('void') && isRefundable(order)) {
        const refund = makeElement('button', 'mini-button', 'Refund');
        refund.type = 'button';
        refund.addEventListener('click', function () { openRefundModal(order); });
        last.appendChild(refund);
      }
    }
    row.appendChild(last);
    table.appendChild(row);
  });
  box.appendChild(table);
}

// Pakua oda zilizochujwa kama CSV (majina ya wateja hayamo, kwa faragha)
function exportRecordsCsv() {
  const data = getRecordData();
  const cell = function (value) {
    return '"' + String(value).replace(/"/g, '""') + '"';
  };
  const lines = [['Order', 'Type', 'Place', 'Items', 'Subtotal', 'Discount', 'Service', 'Tax', 'Total', 'Payment', 'Status', 'Refunded', 'Date', 'Time']
    .map(cell).join(',')];

  data.rows.forEach(function (order) {
    const isPaid = order.status === 'paid';
    const totals = isPaid ? order.final : orderTotals(order);
    const when = new Date(isPaid ? order.paidAt : order.cancelledAt);
    const place = order.type === 'dine-in' ? order.zoneName + ' / ' + order.tableName : TYPE_NAMES[order.type];
    lines.push([order.number, TYPE_NAMES[order.type], place,
      order.lines.reduce(function (sum, line) { return sum + line.qty; }, 0),
      Math.round(totals.subtotal), Math.round(totals.discount), Math.round(totals.service), Math.round(totals.tax), Math.round(totals.total),
      isPaid ? paymentSummary(order) : '', isPaid ? 'Paid' : 'Cancelled', Math.round(refundedAmount(order)),
      toDateValue(when), when.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
    ].map(cell).join(','));
  });

  downloadFile('order-record-' + dateStamp() + '.csv', lines.join('\n'), 'text/csv');
  logAction('backup', 'Order record exported (CSV)', countText(data.rows.length, 'order', 'orders') + ', ' + recordsRangeText());
  showToast('CSV downloaded');
}

let refundOrder = null;   // oda inayorudishiwa pesa

function openRefundModal(order) {
  refundOrder = order;
  document.getElementById('refund-title').textContent = 'Order #' + order.number;
  const box = document.getElementById('refund-lines');
  box.innerHTML = '';

  order.lines.forEach(function (line) {
    const left = refundableQty(line);
    if (left <= 0) {
      return;
    }
    const row = makeElement('div', 'refund-row');
    const info = makeElement('span', '', line.name);
    info.appendChild(makeElement('small', '', ' ' + money(lineUnitPrice(line)) + ' each \u00b7 up to ' + left));
    row.appendChild(info);
    const input = document.createElement('input');
    input.type = 'number';
    input.min = 0;
    input.max = left;
    input.value = 0;
    input.dataset.line = line.id;
    input.addEventListener('input', updateRefundPreview);
    row.appendChild(input);
    box.appendChild(row);
  });
  updateRefundPreview();
  openModal('refund-modal');
}

// Idadi zilizochaguliwa kwenye dirisha la refund ({ lineId: idadi })
function chosenRefundQuantities() {
  const quantities = {};
  document.querySelectorAll('#refund-lines input').forEach(function (input) {
    const line = refundOrder.lines.find(function (entry) { return entry.id === input.dataset.line; });
    quantities[line.id] = Math.min(refundableQty(line), Math.max(0, Math.floor(Number(input.value) || 0)));
  });
  return quantities;
}

function updateRefundPreview() {
  const result = computeRefund(refundOrder, chosenRefundQuantities());
  document.getElementById('refund-amount').textContent = money(result.amount);
  document.getElementById('refund-qty').textContent = '(' + countText(result.quantity, 'item', 'items') + ')';
}

// Thibitisha refund: inahitaji password ya aliyeingia, kisha inaandikwa kwenye oda na kwenye logi
function submitRefund() {
  const order = refundOrder;
  const quantities = chosenRefundQuantities();
  const result = computeRefund(order, quantities);
  if (result.quantity === 0) {
    showToast('Choose at least one item to refund');
    return;
  }
  const reason = document.getElementById('refund-reason').value;
  closeModal('refund-modal');
  askPassword('Refunding ' + money(result.amount) + ' on order #' + order.number + '. Confirm your password.', function () {
    const lines = [];
    order.lines.forEach(function (line) {
      if (quantities[line.id] > 0) {
        line.refunded = (line.refunded || 0) + quantities[line.id];
        lines.push({ lineId: line.id, name: line.name, qty: quantities[line.id] });
      }
    });
    order.refunds = order.refunds || [];
    order.refunds.push({ id: makeId(), time: Date.now(), by: currentUser, reason: reason,
                         amount: result.amount, quantity: result.quantity, lines: lines });
    logAction('void', 'Order refunded', orderRef(order) + ': ' + money(result.amount) + ' (' + countText(result.quantity, 'item', 'items') + '), ' + reason);
    saveData();
    renderRecords();
    showToast('Refunded ' + money(result.amount));
  });
}

function setupRecords() {
  document.getElementById('refund-cancel').addEventListener('click', function () { closeModal('refund-modal'); });
  document.getElementById('refund-all').addEventListener('click', function () {
    document.querySelectorAll('#refund-lines input').forEach(function (input) { input.value = input.max; });
    updateRefundPreview();
  });
  document.getElementById('refund-form').addEventListener('submit', function (event) {
    event.preventDefault();
    submitRefund();
  });

  applyPeriod('today');

  document.getElementById('records-back').addEventListener('click', function () { window.location.hash = '#dashboard'; });

  // Vipindi vya haraka (Today, Yesterday, This week, This month, All time, Custom)
  document.querySelectorAll('#period-chips .chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      if (chip.dataset.period === 'custom') {
        recordsFilter.period = 'custom';   // tarehe zinabaki ulizochagua mwenyewe
      } else {
        applyPeriod(chip.dataset.period);
      }
      renderRecords();
    });
  });

  // Kuchagua tarehe yoyote kunabadilisha kipindi kuwa "Custom"
  ['from', 'to'].forEach(function (name) {
    document.getElementById('records-' + name).addEventListener('change', function (event) {
      recordsFilter[name] = event.target.value;
      recordsFilter.period = 'custom';
      renderRecords();
    });
  });

  document.getElementById('records-method').addEventListener('change', function (event) {
    recordsFilter.method = event.target.value;
    renderRecords();
  });
  document.getElementById('records-status').addEventListener('change', function (event) {
    recordsFilter.status = event.target.value;
    renderRecords();
  });
  document.getElementById('records-search').addEventListener('input', function (event) {
    recordsFilter.search = event.target.value;
    renderRecords();
  });

  document.getElementById('records-clear').addEventListener('click', function () {
    recordsFilter = Object.assign({}, RECORDS_DEFAULTS);
    applyPeriod('today');
    renderRecords();
  });
  document.getElementById('records-export').addEventListener('click', exportRecordsCsv);
}


/* =====================================================
   HII NI REPORT
   Orodha ya kushoto (Sales Data: Overview, Order Report, Checkout Report,
   Tax Report, Product Report; Export: Export List) na ripoti kulia.
   Overview na Product Report zinatumia kichujio kimoja (kipindi, tarehe, aina ya oda).
   Order, Checkout na Tax Report ni kurasa tupu hadi utakaposema zina nini.
   ===================================================== */

const REPORT_NAV = [
  { id: 'sales', title: 'Sales Data', items: [
    { id: 'overview', title: 'Overview' },
    { id: 'order', title: 'Order Report' },
    { id: 'checkout', title: 'Checkout Report' },
    { id: 'tax', title: 'Tax Report' },
    { id: 'product', title: 'Product Report' }
  ] },
  { id: 'export', title: 'Export', items: [
    { id: 'exports', title: 'Export List' }
  ] }
];
const REPORT_PAGE_IDS = ['overview', 'order', 'checkout', 'tax', 'product', 'exports'];

let reportPage = 'overview';                                    // ripoti inayoonekana
let reportNavClosed = {};                                       // makundi yaliyofungwa kwenye orodha ya kushoto
let reportFilter = { period: 'today', from: '', to: '', type: 'all' };
let ongoingChannel = 'store';                                   // In store | Online (Overview)
let chartType = 'line';                                         // line | bar (Overview)
let reportOpen = '';                                            // jopo la Product Report lililofunguliwa
let reportViews = {};                                           // jopo -> 'table' | 'graph'

// Ripoti nne za Product Report
const REPORT_TABLES = [
  { id: 'categories', title: 'Top categories', first: 'Category name', withSales: true, noun: 'categories' },
  { id: 'products', title: 'Top products', first: 'Product', withSales: true, noun: 'products' },
  { id: 'addons', title: 'Top add-on', first: 'Name', withSales: true, noun: 'add-ons' },
  { id: 'modifiers', title: 'Top modifier', first: 'Name', withSales: false, noun: 'modifiers' }
];

// Asilimia yenye desimali moja: 34.5%
function percentText(value) {
  return value.toFixed(1) + '%';
}

// Kategoria ya mstari wa oda (jina lililohifadhiwa wakati wa mauzo, au la sasa kutoka kwenye menu)
function lineCategoryName(line) {
  if (line.categoryName) {
    return line.categoryName;
  }
  const item = line.itemId ? appData.items.find(function (entry) { return entry.id === line.itemId; }) : null;
  const category = item ? appData.categories.find(function (entry) { return entry.id === item.categoryId; }) : null;
  return line.itemId ? (category ? category.name : 'No category') : 'Custom items';
}

// Oda zilizolipwa katika kipindi (na aina ya oda iliyochaguliwa)
function completedOrders() {
  const bounds = filterBounds(reportFilter);
  return appData.orders.filter(function (order) {
    return order.status === 'paid' && order.paidAt >= bounds.start && order.paidAt <= bounds.end &&
           (reportFilter.type === 'all' || order.type === reportFilter.type);
  });
}

function orderQuantity(order) {
  return order.lines.reduce(function (sum, line) { return sum + line.qty; }, 0);
}

// Kokotoa ripoti nne za bidhaa kwa kipindi kilichochaguliwa
function getReportData() {
  const maps = { categories: {}, products: {}, addons: {}, modifiers: {} };

  const add = function (map, key, name, amount, quantity, itemId) {
    const row = map[key] || (map[key] = { name: name, amount: 0, quantity: 0, itemId: itemId || '' });
    row.name = name;
    row.amount += amount;
    row.quantity += quantity;
  };

  completedOrders().forEach(function (order) {
    order.lines.forEach(function (line) {
      const amount = line.price * line.qty;
      const category = lineCategoryName(line);
      add(maps.categories, category.toLowerCase(), category, amount, line.qty);
      add(maps.products, line.itemId || 'custom:' + line.name.toLowerCase(), line.name + (line.itemId ? '' : ' (custom)'), amount, line.qty, line.itemId);
      (line.addons || []).forEach(function (addon) {
        add(maps.addons, addon.id || addon.name.toLowerCase(), addon.name, addon.price * line.qty, line.qty);
      });
      (line.modifiers || []).forEach(function (modifier) {
        add(maps.modifiers, modifier.id || modifier.name.toLowerCase(), modifier.name, 0, line.qty);
      });
    });
  });

  // Geuza kuwa orodha, hesabu uwiano na panga (modifier kwa idadi, nyingine kwa amount)
  const result = {};
  Object.keys(maps).forEach(function (id) {
    const rows = Object.keys(maps[id]).map(function (key) { return maps[id][key]; });
    let totalAmount = 0;
    let totalQuantity = 0;
    rows.forEach(function (row) {
      totalAmount += row.amount;
      totalQuantity += row.quantity;
    });
    rows.forEach(function (row) {
      row.salesRatio = totalAmount > 0 ? row.amount / totalAmount * 100 : 0;
      row.quantityRatio = totalQuantity > 0 ? row.quantity / totalQuantity * 100 : 0;
    });
    rows.sort(function (a, b) {
      if (id === 'modifiers') {
        return b.quantity - a.quantity || a.name.localeCompare(b.name);
      }
      return b.amount - a.amount || b.quantity - a.quantity || a.name.localeCompare(b.name);
    });
    result[id] = { rows: rows, totalAmount: totalAmount, totalQuantity: totalQuantity };
  });
  return result;
}

// ---------- KUFUNGUA NA KUCHORA UKURASA ----------

// Inaitwa kila Report inapofunguka (page = ripoti kutoka kwenye anwani)
function enterReport(page) {
  reportPage = REPORT_PAGE_IDS.indexOf(page) !== -1 ? page : 'overview';
  if (reportFilter.period !== 'custom') {
    const dates = periodDates(reportFilter.period);
    reportFilter.from = dates.from;
    reportFilter.to = dates.to;
  }
  renderReport();
}

// Orodha ya kushoto: Sales Data na Export, kila kundi linafunguka na kufungika
function renderReportNav() {
  const nav = document.getElementById('report-nav');
  nav.innerHTML = '';

  const header = makeElement('div', 'nav-header');
  header.innerHTML = '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="8" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/><rect x="13" y="13" width="8" height="8" rx="2"/></svg>';
  header.appendChild(makeElement('span', '', 'Reports'));
  nav.appendChild(header);

  REPORT_NAV.forEach(function (group) {
    const closed = !!reportNavClosed[group.id];
    const title = makeElement('button', 'nav-group-title');
    title.type = 'button';
    title.appendChild(makeElement('span', '', group.title));
    title.appendChild(makeElement('span', 'nav-toggle', closed ? '+' : '\u2212'));
    title.addEventListener('click', function () {
      reportNavClosed[group.id] = !closed;
      renderReportNav();
    });
    nav.appendChild(title);

    if (!closed) {
      const list = makeElement('div', 'nav-items');
      group.items.forEach(function (item) {
        const link = makeElement('a', 'nav-item' + (item.id === reportPage ? ' is-active' : ''), item.title);
        link.href = '#report/' + item.id;
        list.appendChild(link);
      });
      nav.appendChild(list);
    }
  });
}

function renderReport() {
  renderReportNav();

  document.querySelectorAll('.report-page').forEach(function (page) {
    page.hidden = page.dataset.report !== reportPage;
  });

  // Kichujio kinaonekana kwa Overview na Product Report tu
  const usesFilter = reportPage === 'overview' || reportPage === 'product';
  document.getElementById('report-filter').hidden = !usesFilter;
  document.querySelectorAll('#report-period-chips .chip').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.period === reportFilter.period);
  });
  document.getElementById('report-from').value = reportFilter.from;
  document.getElementById('report-to').value = reportFilter.to;
  document.getElementById('report-type').value = reportFilter.type;

  if (reportPage === 'overview') { renderOverview(); }
  if (reportPage === 'product') { renderProductReport(); }
  if (reportPage === 'exports') { renderExportList(); }
}

// ---------- OVERVIEW ----------

// Muhtasari wa oda zinazoendelea (wazi) kwa chanzo: store au online
function ongoingSummary(channel) {
  let unpaidAmount = 0;
  let unpaidOrders = 0;
  let splitPaid = 0;
  appData.orders.forEach(function (order) {
    if (order.status !== 'open' || order.lines.length === 0 || (order.channel || 'store') !== channel) {
      return;
    }
    const balance = orderBalance(order);
    if (balance > 0) {
      unpaidAmount += balance;
      unpaidOrders++;
    }
    splitPaid += paidSoFar(order);   // kilicholipwa tayari kwenye bili zilizogawanywa
  });
  return { unpaidAmount: unpaidAmount, unpaidOrders: unpaidOrders, splitPaid: splitPaid };
}

// Refund zilizofanyika katika kipindi (kwa muda wa refund yenyewe)
function refundTotals() {
  const bounds = filterBounds(reportFilter);
  let amount = 0;
  let quantity = 0;
  appData.orders.forEach(function (order) {
    if (reportFilter.type !== 'all' && order.type !== reportFilter.type) {
      return;
    }
    (order.refunds || []).forEach(function (refund) {
      if (refund.time >= bounds.start && refund.time <= bounds.end) {
        amount += refund.amount;
        quantity += refund.quantity;
      }
    });
  });
  return { amount: amount, quantity: quantity };
}

// Gawa oda zilizokamilika kwenye vipande vya muda: saa (siku moja), siku (hadi 62) au miezi
function chartBuckets(orders) {
  let start = reportFilter.from ? new Date(reportFilter.from + 'T00:00:00') : null;
  let end = reportFilter.to ? new Date(reportFilter.to + 'T00:00:00') : new Date();
  if (!start) {
    let earliest = Date.now();    // All time: kuanzia oda ya kwanza
    orders.forEach(function (order) { earliest = Math.min(earliest, order.paidAt); });
    start = new Date(earliest);
  }
  start.setHours(0, 0, 0, 0);
  end.setHours(0, 0, 0, 0);
  if (end < start) {
    end = new Date(start);
  }
  const days = Math.round((end - start) / 86400000) + 1;
  const buckets = [];
  let indexOf;

  if (days <= 1) {
    for (let hour = 0; hour < 24; hour++) {
      buckets.push({ label: padNumber(hour) + ':00', amount: 0, quantity: 0, orders: 0 });
    }
    indexOf = function (time) { return new Date(time).getHours(); };
  } else if (days <= 62) {
    for (let day = 0; day < days; day++) {
      const date = new Date(start);
      date.setDate(start.getDate() + day);
      buckets.push({ label: date.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' }), amount: 0, quantity: 0, orders: 0 });
    }
    indexOf = function (time) {
      const date = new Date(time);
      date.setHours(0, 0, 0, 0);
      return Math.round((date - start) / 86400000);
    };
  } else {
    const months = (end.getFullYear() - start.getFullYear()) * 12 + end.getMonth() - start.getMonth() + 1;
    for (let month = 0; month < months; month++) {
      const date = new Date(start.getFullYear(), start.getMonth() + month, 1);
      buckets.push({ label: date.toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }), amount: 0, quantity: 0, orders: 0 });
    }
    indexOf = function (time) {
      const date = new Date(time);
      return (date.getFullYear() - start.getFullYear()) * 12 + date.getMonth() - start.getMonth();
    };
  }

  orders.forEach(function (order) {
    const bucket = buckets[indexOf(order.paidAt)];
    if (bucket) {
      bucket.amount += order.final.total;
      bucket.quantity += orderQuantity(order);
      bucket.orders++;
    }
  });
  return buckets;
}

// Kikomo cha juu cha mhimili kilicho "nadhifu": 1, 2, 5, 10, 20, 50...
function niceMax(value) {
  if (value <= 0) {
    return 1;
  }
  const power = Math.pow(10, Math.floor(Math.log10(value)));
  const fraction = value / power;
  return (fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10) * power;
}

// Namba fupi kwa mhimili: 25000 -> 25K
function compactNumber(value) {
  if (value >= 1000000) { return (value / 1000000).toFixed(value % 1000000 === 0 ? 0 : 1) + 'M'; }
  if (value >= 1000) { return (value / 1000).toFixed(value % 1000 === 0 ? 0 : 1) + 'K'; }
  return String(Math.round(value * 10) / 10);
}

// Chora graph (line au bar) yenye mihimili miwili: amount kushoto, quantity kulia, na kisanduku cha maelezo
// ukisogeza kidole/mouse. Inatumiwa na Overview na Product Report ili ziwe na mtindo mmoja.
// rows = [{ label, fullLabel, amount, quantity, note, active }]; options.withAmount = false -> quantity peke yake
function drawChart(svg, wrap, tip, rows, options) {
  const showAmount = options.withAmount !== false;
  svg.innerHTML = '';
  tip.hidden = true;

  const width = Math.max(340, wrap.clientWidth);
  const height = 340;
  const margin = { left: 64, right: showAmount ? 46 : 18, top: 18, bottom: 46 };
  const plotWidth = width - margin.left - margin.right;
  const plotHeight = height - margin.top - margin.bottom;
  svg.setAttribute('width', width);
  svg.setAttribute('height', height);
  svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);

  let maxAmount = 0;
  let maxQuantity = 0;
  let hasData = false;
  rows.forEach(function (row) {
    maxAmount = Math.max(maxAmount, row.amount);
    maxQuantity = Math.max(maxQuantity, row.quantity);
    hasData = hasData || row.active;
  });
  const quantityMax = Math.max(5, niceMax(maxQuantity));    // angalau 5, ili namba za mhimili ziwe kamili
  const leftMax = showAmount ? niceMax(maxAmount) : quantityMax;
  const steps = 5;
  const count = rows.length;

  // Mistari ya mlalo na namba za mihimili
  const grid = svgElement('g', { class: 'chart-grid' });
  const axis = svgElement('g', { class: 'chart-axis' });
  for (let step = 0; step <= steps; step++) {
    const y = margin.top + plotHeight - plotHeight * step / steps;
    grid.appendChild(svgElement('line', { x1: margin.left, x2: margin.left + plotWidth, y1: y, y2: y }));
    const left = svgElement('text', { x: margin.left - 8, y: y + 4, 'text-anchor': 'end' });
    left.textContent = compactNumber(leftMax * step / steps);
    axis.appendChild(left);
    if (showAmount) {
      const right = svgElement('text', { x: margin.left + plotWidth + 8, y: y + 4, 'text-anchor': 'start' });
      right.textContent = compactNumber(quantityMax * step / steps);
      axis.appendChild(right);
    }
  }
  svg.appendChild(grid);

  // Maandishi ya chini yasijazane, kwa hiyo yanaruka kulingana na wingi
  const labelStep = Math.ceil(count / 12);
  rows.forEach(function (row, index) {
    if (index % labelStep === 0) {
      const label = svgElement('text', { x: margin.left + plotWidth * (index + 0.5) / count, y: height - 18, 'text-anchor': 'middle' });
      label.textContent = row.label;
      axis.appendChild(label);
    }
  });
  svg.appendChild(axis);

  const xCenter = function (index) { return margin.left + plotWidth * (index + 0.5) / count; };
  const yAmount = function (value) { return margin.top + plotHeight - plotHeight * value / leftMax; };
  const yQuantity = function (value) { return margin.top + plotHeight - plotHeight * value / quantityMax; };
  const marks = [];   // vitu vya kuangaza kwa kila kipande

  if (chartType === 'line') {
    const quantityGroup = svgElement('g', { class: 'chart-quantity' });
    quantityGroup.appendChild(svgElement('polyline', { class: 'chart-line',
      points: rows.map(function (row, index) { return xCenter(index) + ',' + yQuantity(row.quantity); }).join(' ') }));
    const amountGroup = svgElement('g', { class: 'chart-amount' });
    if (showAmount) {
      amountGroup.appendChild(svgElement('polyline', { class: 'chart-line',
        points: rows.map(function (row, index) { return xCenter(index) + ',' + yAmount(row.amount); }).join(' ') }));
    }
    rows.forEach(function (row, index) {
      const pair = [];
      if (showAmount) {
        const pointA = svgElement('circle', { class: 'chart-point', cx: xCenter(index), cy: yAmount(row.amount), r: 4 });
        amountGroup.appendChild(pointA);
        pair.push(pointA);
      }
      const pointQ = svgElement('circle', { class: 'chart-point', cx: xCenter(index), cy: yQuantity(row.quantity), r: 4 });
      quantityGroup.appendChild(pointQ);
      pair.push(pointQ);
      marks.push(pair);
    });
    if (showAmount) {
      svg.appendChild(amountGroup);
    }
    svg.appendChild(quantityGroup);
  } else {
    const barWidth = Math.max(3, Math.min(28, plotWidth / count * (showAmount ? 0.34 : 0.5)));
    rows.forEach(function (row, index) {
      const x = xCenter(index);
      const pair = [];
      if (showAmount) {
        const heightA = plotHeight * row.amount / leftMax;
        const barA = svgElement('rect', { class: 'chart-bar chart-amount', x: x - barWidth - 1, y: margin.top + plotHeight - heightA, width: barWidth, height: heightA, rx: 3 });
        svg.appendChild(barA);
        pair.push(barA);
      }
      const heightQ = plotHeight * row.quantity / quantityMax;
      const barQ = svgElement('rect', { class: 'chart-bar chart-quantity', x: showAmount ? x + 1 : x - barWidth / 2, y: margin.top + plotHeight - heightQ, width: barWidth, height: heightQ, rx: 3 });
      svg.appendChild(barQ);
      pair.push(barQ);
      marks.push(pair);
    });
  }

  if (!hasData) {
    const empty = svgElement('text', { class: 'chart-empty', x: margin.left + plotWidth / 2, y: margin.top + plotHeight / 2 });
    empty.textContent = options.emptyText || 'Nothing to show for this period.';
    svg.appendChild(empty);
  }

  // Mstari wa kuongoza na maeneo ya kugusa: kila kipande kina eneo lake
  const guide = svgElement('line', { class: 'chart-guide', x1: 0, x2: 0, y1: margin.top, y2: margin.top + plotHeight, style: 'display:none' });
  svg.appendChild(guide);

  const hideTip = function () {
    tip.hidden = true;
    guide.style.display = 'none';
    marks.forEach(function (pair) {
      pair.forEach(function (mark) { mark.classList.remove('is-active', 'is-dim'); });
    });
  };
  const showTip = function (index) {
    const row = rows[index];
    const x = xCenter(index);
    guide.setAttribute('x1', x);
    guide.setAttribute('x2', x);
    guide.style.display = '';
    marks.forEach(function (pair, markIndex) {
      pair.forEach(function (mark) {
        mark.classList.toggle('is-active', chartType === 'line' && markIndex === index);
        mark.classList.toggle('is-dim', chartType === 'bar' && markIndex !== index);
      });
    });

    // Kisanduku: jina/muda, amount na quantity za kipande hiki
    tip.innerHTML = '';
    tip.appendChild(makeElement('strong', '', row.fullLabel || row.label));
    if (showAmount) {
      const amountLine = makeElement('div');
      amountLine.appendChild(makeElement('i', 'legend-dot legend-amount'));
      amountLine.appendChild(document.createTextNode('Amount: ' + money(row.amount)));
      tip.appendChild(amountLine);
    }
    const quantityLine = makeElement('div');
    quantityLine.appendChild(makeElement('i', 'legend-dot legend-quantity'));
    quantityLine.appendChild(document.createTextNode('Quantity: ' + row.quantity));
    tip.appendChild(quantityLine);
    if (row.note) {
      tip.appendChild(makeElement('small', '', row.note));
    }
    tip.hidden = false;

    // Weka kisanduku kando ya kipande, kikiwa ndani ya graph
    const tipWidth = tip.offsetWidth;
    tip.style.left = Math.min(Math.max(4, x + 14), width - tipWidth - 4) + 'px';
    tip.style.top = (margin.top + 6) + 'px';
  };

  rows.forEach(function (row, index) {
    const hit = svgElement('rect', {
      class: 'chart-hit', x: margin.left + plotWidth * index / count, y: margin.top, width: plotWidth / count, height: plotHeight
    });
    hit.addEventListener('pointerenter', function () { showTip(index); });
    hit.addEventListener('pointermove', function () { showTip(index); });
    hit.addEventListener('pointerdown', function () { showTip(index); });   // kidole kwenye simu
    svg.appendChild(hit);
  });
  svg.onpointerleave = hideTip;
}

// Graph ya Overview: oda zilizokamilika kwa muda
function drawOverviewChart(buckets) {
  const rows = buckets.map(function (bucket) {
    return { label: bucket.label, amount: bucket.amount, quantity: bucket.quantity,
             note: countText(bucket.orders, 'order', 'orders'), active: bucket.orders > 0 };
  });
  drawChart(document.getElementById('overview-chart'), document.getElementById('chart-wrap'),
            document.getElementById('chart-tip'), rows, { withAmount: true, emptyText: 'No completed orders in this period.' });
}

function renderOverview() {
  // 1. Oda zinazoendelea
  document.querySelectorAll('#ongoing-chips .chip').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.ongoing === ongoingChannel);
  });
  const ongoing = ongoingSummary(ongoingChannel);
  document.getElementById('ov-unpaid-amount').textContent = money(ongoing.unpaidAmount);
  document.getElementById('ov-unpaid-orders').textContent = String(ongoing.unpaidOrders);
  document.getElementById('ov-split-paid').textContent = money(ongoing.splitPaid);

  // 2. Oda zilizokamilika: graph
  document.querySelectorAll('#chart-type-chips .chip').forEach(function (chip) {
    chip.classList.toggle('chip-active', chip.dataset.chart === chartType);
  });
  const orders = completedOrders();
  drawOverviewChart(chartBuckets(orders));

  // 3. Amount - Refund = Actual sales
  let amount = 0;
  let quantity = 0;
  orders.forEach(function (order) {
    amount += order.final.total;
    quantity += orderQuantity(order);
  });
  const refunds = refundTotals();
  document.getElementById('eq-amount').textContent = money(amount);
  document.getElementById('eq-amount-qty').textContent = countText(quantity, 'item', 'items');
  document.getElementById('eq-refund').textContent = money(refunds.amount);
  document.getElementById('eq-refund-qty').textContent = countText(refunds.quantity, 'item', 'items');
  document.getElementById('eq-actual').textContent = money(amount - refunds.amount);
}

// ---------- PRODUCT REPORT ----------

// Seli ya uwiano: asilimia na mstari mwembamba
function ratioCell(value) {
  const cell = makeElement('td', 'ratio');
  cell.appendChild(makeElement('span', 'ratio-text', percentText(value)));
  const bar = makeElement('span', 'ratio-bar');
  bar.style.setProperty('--ratio', Math.min(100, value) + '%');
  cell.appendChild(bar);
  return cell;
}

// Jedwali la ripoti moja
function buildReportTable(definition, report) {
  const table = makeElement('table', 'report-table');
  const head = makeElement('tr');
  const titles = definition.withSales
    ? [definition.first, 'Amount', 'Sales ratio', 'Quantity', 'Quantity ratio']
    : [definition.first, 'Quantity', 'Quantity ratio'];
  titles.forEach(function (title, index) {
    head.appendChild(makeElement('th', index === 0 ? '' : 'number', title));
  });
  table.appendChild(head);

  report.rows.forEach(function (row, index) {
    const tr = makeElement('tr');
    const name = makeElement('td');
    name.appendChild(makeElement('span', 'rank', String(index + 1)));
    if (definition.id === 'products' && row.itemId && itemImages[row.itemId]) {
      const photo = makeElement('img', 'thumb');       // picha ya bidhaa
      photo.src = itemImages[row.itemId];
      photo.alt = row.name;
      name.appendChild(photo);
    }
    name.appendChild(document.createTextNode(row.name));
    tr.appendChild(name);
    if (definition.withSales) {
      tr.appendChild(makeElement('td', 'number', money(row.amount)));
      tr.appendChild(ratioCell(row.salesRatio));
    }
    tr.appendChild(makeElement('td', 'number', String(row.quantity)));
    tr.appendChild(ratioCell(row.quantityRatio));
    table.appendChild(tr);
  });

  // Safu ya jumla chini ya jedwali
  const foot = makeElement('tfoot');
  const total = makeElement('tr');
  total.appendChild(makeElement('td', '', 'Total'));
  if (definition.withSales) {
    total.appendChild(makeElement('td', 'number', money(report.totalAmount)));
    total.appendChild(makeElement('td', 'number', '100.0%'));
  }
  total.appendChild(makeElement('td', 'number', String(report.totalQuantity)));
  total.appendChild(makeElement('td', 'number', '100.0%'));
  foot.appendChild(total);
  table.appendChild(foot);
  return table;
}

// Graph ya ripoti moja (wale 10 wa juu): mtindo uleule wa Overview, yaani Line/Bar, amount (machungwa) na quantity (bluu).
// Inarudisha kisanduku cha graph na kazi ya kuichora (inaitwa baada ya kisanduku kuwekwa kwenye ukurasa, ili upana ujulikane).
function buildChartView(definition, report) {
  const box = makeElement('div', 'chart-view');

  // Vitufe vya Line / Bar (vinabadilisha Overview na Product Report pamoja)
  const chips = makeElement('div', 'chips');
  [['line', 'Line'], ['bar', 'Bar']].forEach(function (option) {
    const chip = makeElement('button', 'chip' + (option[0] === chartType ? ' chip-active' : ''), option[1]);
    chip.type = 'button';
    chip.addEventListener('click', function () {
      chartType = option[0];
      renderProductReport();
    });
    chips.appendChild(chip);
  });
  box.appendChild(chips);

  const legend = makeElement('div', 'chart-legend');
  if (definition.withSales) {
    const amountLegend = makeElement('span');
    amountLegend.appendChild(makeElement('i', 'legend-dot legend-amount'));
    amountLegend.appendChild(document.createTextNode('Amount'));
    legend.appendChild(amountLegend);
  }
  const quantityLegend = makeElement('span');
  quantityLegend.appendChild(makeElement('i', 'legend-dot legend-quantity'));
  quantityLegend.appendChild(document.createTextNode('Quantity'));
  legend.appendChild(quantityLegend);
  box.appendChild(legend);

  const wrap = makeElement('div', 'chart-wrap');
  const svg = svgElement('svg', { role: 'img', 'aria-label': definition.title + ' chart' });
  const tip = makeElement('div', 'chart-tip');
  tip.hidden = true;
  wrap.appendChild(svg);
  wrap.appendChild(tip);
  box.appendChild(wrap);
  if (report.rows.length > 10) {
    box.appendChild(makeElement('p', 'settings-note', 'Showing the top 10 of ' + report.rows.length + '. Download the CSV for all of them.'));
  }

  const rows = report.rows.slice(0, 10).map(function (row) {
    return {
      label: row.name.length > 11 ? row.name.slice(0, 10) + '\u2026' : row.name,   // jina refu linafupishwa chini; kisanduku kinaonyesha lote
      fullLabel: row.name, amount: row.amount, quantity: row.quantity, active: true,
      note: (definition.withSales ? 'Sales ratio ' + percentText(row.salesRatio) + ' \u00b7 ' : '') + 'Quantity ratio ' + percentText(row.quantityRatio)
    };
  });
  return { box: box, draw: function () { drawChart(svg, wrap, tip, rows, { withAmount: definition.withSales }); } };
}

function renderProductReport() {
  const data = getReportData();
  const container = document.getElementById('report-panels');
  container.innerHTML = '';
  const pendingCharts = [];   // graph zinachorwa baada ya kuwekwa kwenye ukurasa

  REPORT_TABLES.forEach(function (definition) {
    const report = data[definition.id];
    const isOpen = reportOpen === definition.id;
    const view = reportViews[definition.id] || 'table';
    const panel = makeElement('section', 'report-panel glass' + (isOpen ? ' is-open' : ''));

    // Kichwa cha jopo: jina, muhtasari mfupi na kitufe cha kufungua/kufunga
    const head = makeElement('button', 'report-head');
    head.type = 'button';
    head.appendChild(makeElement('strong', '', definition.title));
    head.appendChild(makeElement('span', 'report-summary',
      report.rows.length === 0 ? 'No data in this period'
        : report.rows.length + ' ' + definition.noun + ' \u00b7 ' + (definition.withSales ? money(report.totalAmount) : report.totalQuantity + ' used')));
    head.appendChild(makeElement('span', 'report-toggle', isOpen ? 'Close' : 'Open'));
    head.addEventListener('click', function () {
      reportOpen = isOpen ? '' : definition.id;
      renderProductReport();
    });
    panel.appendChild(head);

    if (isOpen) {
      const body = makeElement('div', 'report-body');
      if (report.rows.length === 0) {
        body.appendChild(makeElement('p', 'records-empty', 'No sales in this period.'));
      } else {
        if (view === 'graph') {
          const chart = buildChartView(definition, report);
          body.appendChild(chart.box);
          pendingCharts.push(chart.draw);
        } else {
          body.appendChild(buildReportTable(definition, report));
        }
        const buttons = makeElement('div', 'button-row');

        // Kitufe kinachokupeleka kwenye graph (na kurudi kwenye jedwali)
        const toggle = makeElement('button', 'action action-main', view === 'graph' ? 'View table' : 'View graph');
        toggle.type = 'button';
        toggle.addEventListener('click', function () {
          reportViews[definition.id] = view === 'graph' ? 'table' : 'graph';
          renderProductReport();
        });
        buttons.appendChild(toggle);

        const download = makeElement('button', 'action', 'Download CSV');
        download.type = 'button';
        download.addEventListener('click', function () { exportReportCsv(definition, report); });
        buttons.appendChild(download);
        body.appendChild(buttons);
      }
      panel.appendChild(body);
    }
    container.appendChild(panel);
  });
  pendingCharts.forEach(function (draw) { draw(); });
}

// Pakua ripoti iliyofunguliwa kama CSV
function exportReportCsv(definition, report) {
  const cell = function (value) { return '"' + String(value).replace(/"/g, '""') + '"'; };
  const titles = definition.withSales
    ? [definition.first, 'Amount', 'Sales ratio', 'Quantity', 'Quantity ratio']
    : [definition.first, 'Quantity', 'Quantity ratio'];
  const lines = [titles.map(cell).join(',')];
  report.rows.forEach(function (row) {
    const values = definition.withSales
      ? [row.name, Math.round(row.amount), percentText(row.salesRatio), row.quantity, percentText(row.quantityRatio)]
      : [row.name, row.quantity, percentText(row.quantityRatio)];
    lines.push(values.map(cell).join(','));
  });
  downloadFile('report-' + definition.id + '-' + dateStamp() + '.csv', lines.join('\n'), 'text/csv');
  logAction('backup', 'Report exported (CSV)', definition.title + ', ' + (reportFilter.from || 'start') + ' to ' + (reportFilter.to || 'now'));
  showToast('CSV downloaded');
}

// ---------- EXPORT LIST ----------

// Orodha ya mafaili yote yaliyopakuliwa (kutoka kwenye logi): nani na lini
function renderExportList() {
  const box = document.getElementById('export-list');
  box.innerHTML = '';
  const entries = getAudit(appEmail).filter(function (entry) {
    return /export|download/i.test(entry.action);
  }).reverse();

  if (entries.length === 0) {
    box.appendChild(makeElement('p', 'records-empty', 'Nothing has been exported yet.'));
    return;
  }
  const table = makeElement('table', 'records-table');
  const head = makeElement('tr');
  ['Time', 'Exported by', 'File', 'Details'].forEach(function (title) { head.appendChild(makeElement('th', '', title)); });
  table.appendChild(head);
  entries.forEach(function (entry) {
    const row = makeElement('tr');
    row.appendChild(makeElement('td', '', formatFullTime(entry.time)));
    row.appendChild(makeElement('td', '', entry.user + (entry.role ? ' (' + entry.role + ')' : '')));
    row.appendChild(makeElement('td', '', entry.action));
    row.appendChild(makeElement('td', '', entry.details));
    table.appendChild(row);
  });
  box.appendChild(table);
}

function setupReport() {
  document.getElementById('report-back').addEventListener('click', function () { window.location.hash = '#dashboard'; });
  document.getElementById('help-button').addEventListener('click', function () { openModal('help-modal'); });
  document.getElementById('help-close').addEventListener('click', function () { closeModal('help-modal'); });

  // Vipindi vya haraka
  document.querySelectorAll('#report-period-chips .chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      reportFilter.period = chip.dataset.period;
      if (reportFilter.period !== 'custom') {
        const dates = periodDates(reportFilter.period);
        reportFilter.from = dates.from;
        reportFilter.to = dates.to;
      }
      renderReport();
    });
  });

  // Kuchagua tarehe yoyote kunabadilisha kipindi kuwa "Custom"
  ['from', 'to'].forEach(function (name) {
    document.getElementById('report-' + name).addEventListener('change', function (event) {
      reportFilter[name] = event.target.value;
      reportFilter.period = 'custom';
      renderReport();
    });
  });
  document.getElementById('report-type').addEventListener('change', function (event) {
    reportFilter.type = event.target.value;
    renderReport();
  });

  // Overview: In store / Online na Line / Bar
  document.querySelectorAll('#ongoing-chips .chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      ongoingChannel = chip.dataset.ongoing;
      renderOverview();
    });
  });
  document.querySelectorAll('#chart-type-chips .chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      chartType = chip.dataset.chart;
      renderOverview();
    });
  });

  // Graph inachorwa upya skrini ikibadilika ukubwa
  window.addEventListener('resize', function () {
    if (document.body.dataset.view === 'report' && reportPage === 'overview') {
      renderOverview();
    } else if (document.body.dataset.view === 'report' && reportPage === 'product') {
      renderProductReport();
    }
  });
}


/* =====================================================
   HII NI STORE INFO (TAARIFA ZA DUKA, SAA ZA BIASHARA NA USAJILI)
   Kupatikana: Settings > Store info
   ===================================================== */

const APP_VERSION = '1.0.0';   // toleo la R-Sphere (badilisha hapa ukitoa toleo jipya)

// Nchi, saa yake kuu na msimbo wa simu (msimbo unaonekana kama mfano kwenye namba ya mawasiliano)
const COUNTRIES = [
  { name: 'Tanzania', zone: 'Africa/Dar_es_Salaam', dial: '+255' }, { name: 'Kenya', zone: 'Africa/Nairobi', dial: '+254' },
  { name: 'Uganda', zone: 'Africa/Kampala', dial: '+256' }, { name: 'Rwanda', zone: 'Africa/Kigali', dial: '+250' },
  { name: 'Burundi', zone: 'Africa/Bujumbura', dial: '+257' }, { name: 'DR Congo', zone: 'Africa/Kinshasa', dial: '+243' },
  { name: 'Zambia', zone: 'Africa/Lusaka', dial: '+260' }, { name: 'Malawi', zone: 'Africa/Blantyre', dial: '+265' },
  { name: 'Mozambique', zone: 'Africa/Maputo', dial: '+258' }, { name: 'Zimbabwe', zone: 'Africa/Harare', dial: '+263' },
  { name: 'South Africa', zone: 'Africa/Johannesburg', dial: '+27' }, { name: 'Ethiopia', zone: 'Africa/Addis_Ababa', dial: '+251' },
  { name: 'Nigeria', zone: 'Africa/Lagos', dial: '+234' }, { name: 'Ghana', zone: 'Africa/Accra', dial: '+233' },
  { name: 'Egypt', zone: 'Africa/Cairo', dial: '+20' }, { name: 'Morocco', zone: 'Africa/Casablanca', dial: '+212' },
  { name: 'United Arab Emirates', zone: 'Asia/Dubai', dial: '+971' }, { name: 'India', zone: 'Asia/Kolkata', dial: '+91' },
  { name: 'China', zone: 'Asia/Shanghai', dial: '+86' }, { name: 'United Kingdom', zone: 'Europe/London', dial: '+44' },
  { name: 'Germany', zone: 'Europe/Berlin', dial: '+49' }, { name: 'France', zone: 'Europe/Paris', dial: '+33' },
  { name: 'United States', zone: 'America/New_York', dial: '+1' }, { name: 'Canada', zone: 'America/Toronto', dial: '+1' },
  { name: 'Brazil', zone: 'America/Sao_Paulo', dial: '+55' }, { name: 'Australia', zone: 'Australia/Sydney', dial: '+61' }
];

const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const DAY_ORDER = [1, 2, 3, 4, 5, 6, 0];   // wiki inaanza Jumatatu
const DAY_MODES = { everyday: 'Every day', five: 'Five days (Mon - Fri)', weekend: 'Weekend (Sat - Sun)', custom: 'Choose days' };

let hoursDraft = [];   // nakala ya saa za biashara inayohaririwa kabla ya kuhifadhi

// Orodha ya saa zote (kutoka kivinjari), pamoja na zile za nchi zilizo kwenye orodha
function timeZoneList() {
  let zones = [];
  try {
    zones = Intl.supportedValuesOf('timeZone');
  } catch (error) {
    zones = [];
  }
  COUNTRIES.forEach(function (country) {
    if (zones.indexOf(country.zone) === -1) {
      zones.push(country.zone);
    }
  });
  if (zones.indexOf('UTC') === -1) {
    zones.push('UTC');
  }
  return zones.sort();
}

function countryByName(name) {
  return COUNTRIES.find(function (country) { return country.name === name; }) || COUNTRIES[0];
}

// Jaza fomu za Store info kwa thamani za sasa
function fillStoreForms() {
  const store = appData.settings.store;

  const countrySelect = document.getElementById('store-country');
  if (countrySelect.options.length === 0) {
    COUNTRIES.forEach(function (country) {
      countrySelect.appendChild(makeElement('option', '', country.name)).value = country.name;
    });
  }
  const zoneSelect = document.getElementById('store-timezone');
  if (zoneSelect.options.length === 0) {
    timeZoneList().forEach(function (zone) {
      zoneSelect.appendChild(makeElement('option', '', zone.replace(/_/g, ' '))).value = zone;
    });
  }
  if (!Array.prototype.some.call(zoneSelect.options, function (option) { return option.value === store.timeZone; })) {
    zoneSelect.appendChild(makeElement('option', '', store.timeZone)).value = store.timeZone;
  }

  document.getElementById('store-code').value = store.code;
  document.getElementById('store-name').value = store.name;
  document.getElementById('store-phone').value = store.phone;
  document.getElementById('store-phone').placeholder = countryByName(store.country).dial + ' 7XX XXX XXX';
  countrySelect.value = store.country;
  zoneSelect.value = store.timeZone;
  document.getElementById('store-address').value = store.address;
  document.getElementById('store-lat').value = store.lat;
  document.getElementById('store-lng').value = store.lng;
  updateMapLink();

  document.getElementById('app-version').textContent = APP_VERSION;
  document.getElementById('sub-plan').value = store.plan;
  document.getElementById('sub-expires').value = store.expires;
  document.getElementById('subscription-status').textContent = subscriptionState().text;
}

// Kiungo cha "Open in Maps" kinaonekana pale latitudo na longitudo ni sahihi
function updateMapLink() {
  const latText = document.getElementById('store-lat').value.trim();
  const lngText = document.getElementById('store-lng').value.trim();
  const valid = latText !== '' && lngText !== '' && !isNaN(Number(latText)) && !isNaN(Number(lngText));
  const link = document.getElementById('store-map');
  link.hidden = !valid;
  if (valid) {
    link.href = 'https://www.google.com/maps?q=' + Number(latText) + ',' + Number(lngText);
  }
}

// Weka mahali pa kifaa hiki kwenye latitudo na longitudo (kivinjari kitaomba ruhusa)
function useMyLocation() {
  if (!navigator.geolocation) {
    showToast('Location is not available on this device');
    return;
  }
  navigator.geolocation.getCurrentPosition(function (position) {
    document.getElementById('store-lat').value = position.coords.latitude.toFixed(5);
    document.getElementById('store-lng').value = position.coords.longitude.toFixed(5);
    updateMapLink();
    showToast('Location added. Press Save.');
  }, function () {
    showToast('Could not get your location');
  });
}

// Hifadhi taarifa za duka (logi inaandika majina ya sehemu zilizobadilika tu, si namba ya simu)
function saveStoreDetails() {
  const store = appData.settings.store;
  const name = document.getElementById('store-name').value.trim();
  const phone = document.getElementById('store-phone').value.trim();
  const latText = document.getElementById('store-lat').value.trim();
  const lngText = document.getElementById('store-lng').value.trim();

  if (name === '') {
    showToast('Please enter the store name');
    return;
  }
  if (phone !== '' && !/^[0-9+()\-\s]{6,24}$/.test(phone)) {
    showToast('Enter a valid contact number');
    return;
  }
  if (latText !== '' || lngText !== '') {
    const lat = Number(latText);
    const lng = Number(lngText);
    if (latText === '' || lngText === '' || isNaN(lat) || isNaN(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
      showToast('Latitude and longitude must both be valid numbers');
      return;
    }
  }

  const next = {
    code: document.getElementById('store-code').value.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, ''),
    name: name,
    phone: phone,
    country: document.getElementById('store-country').value,
    timeZone: document.getElementById('store-timezone').value,
    address: document.getElementById('store-address').value.trim(),
    lat: latText,
    lng: lngText
  };
  const changed = Object.keys(next).filter(function (key) { return next[key] !== store[key]; });
  Object.assign(store, next);

  logAction('settings', 'Store details saved', changed.join(', '));
  saveData();
  fillStoreForms();
  showToast('Saved');
}

// ---------- SAA ZA BIASHARA ----------

// Siku (0 = Jumapili ... 6 = Jumamosi) ambazo sheria hii ya saa inahusu
function ruleDays(rule) {
  if (rule.days === 'everyday') { return [0, 1, 2, 3, 4, 5, 6]; }
  if (rule.days === 'five') { return [1, 2, 3, 4, 5]; }
  if (rule.days === 'weekend') { return [6, 0]; }
  return rule.custom.slice();
}

// "08:30" -> dakika tangu usiku wa manane
function timeToMinutes(text) {
  const parts = text.split(':');
  return Number(parts[0]) * 60 + Number(parts[1]);
}

// Siku na dakika za sasa kwa saa ya duka
function storeNow() {
  const options = { weekday: 'long', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  let parts;
  try {
    parts = new Intl.DateTimeFormat('en-GB', Object.assign({ timeZone: appData.settings.store.timeZone }, options)).formatToParts(new Date());
  } catch (error) {
    parts = new Intl.DateTimeFormat('en-GB', options).formatToParts(new Date());
  }
  const get = function (type) { return parts.find(function (part) { return part.type === type; }).value; };
  return { day: DAY_NAMES.indexOf(get('weekday').slice(0, 3)), minutes: Number(get('hour')) * 60 + Number(get('minute')) };
}

// Je, duka liko wazi sasa? Inatumia saa zilizohifadhiwa na saa ya duka
function storeStatus() {
  const rules = appData.settings.store.hours;
  if (rules.length === 0) {
    return { open: null, text: 'Business hours are not set yet.' };
  }
  const now = storeNow();
  let closes = '';

  rules.forEach(function (rule) {
    if (closes) {
      return;
    }
    const days = ruleDays(rule);
    if (rule.allDay) {
      if (days.indexOf(now.day) !== -1) { closes = 'all day'; }
      return;
    }
    const from = timeToMinutes(rule.from);
    const to = timeToMinutes(rule.to);
    if (to > from) {
      if (days.indexOf(now.day) !== -1 && now.minutes >= from && now.minutes < to) { closes = rule.to; }
    } else {
      // Inafungwa baada ya usiku wa manane: sehemu ya kwanza ni jioni ya leo, ya pili ni asubuhi ya siku inayofuata
      if (days.indexOf(now.day) !== -1 && now.minutes >= from) { closes = rule.to; }
      else if (days.indexOf((now.day + 6) % 7) !== -1 && now.minutes < to) { closes = rule.to; }
    }
  });

  if (!closes) {
    return { open: false, text: 'Closed now' };
  }
  return { open: true, text: closes === 'all day' ? 'Open now (24 hours today)' : 'Open now \u00b7 closes at ' + closes };
}

function renderHoursStatus() {
  const status = storeStatus();
  document.getElementById('hours-status').textContent = status.text;
  const dot = document.getElementById('hours-dot');
  dot.className = 'status-dot' + (status.open === true ? ' is-open' : (status.open === false ? ' is-closed' : ''));
}

// Chora kadi za saa za biashara kutoka kwenye nakala (hoursDraft)
function renderHours() {
  const list = document.getElementById('hours-list');
  list.innerHTML = '';
  if (hoursDraft.length === 0) {
    list.appendChild(makeElement('p', 'list-empty', 'No business hours yet. Press "+ Add business hours".'));
  }

  hoursDraft.forEach(function (rule, index) {
    const card = makeElement('div', 'hours-card');
    const top = makeElement('div', 'hours-top');

    // Kitufe cha siku: kila siku, siku tano, wikendi au chagua siku
    const select = makeElement('select');
    Object.keys(DAY_MODES).forEach(function (mode) {
      select.appendChild(makeElement('option', '', DAY_MODES[mode])).value = mode;
    });
    select.value = rule.days;
    select.addEventListener('change', function () {
      rule.days = select.value;
      renderHours();
    });
    top.appendChild(select);

    // Wazi masaa 24
    const allDay = makeElement('label', 'allday');
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = rule.allDay;
    check.addEventListener('change', function () {
      rule.allDay = check.checked;
      renderHours();
    });
    allDay.appendChild(check);
    allDay.appendChild(document.createTextNode('Open 24 hours'));
    top.appendChild(allDay);

    top.appendChild(miniButton('Remove', function () {
      hoursDraft.splice(index, 1);
      renderHours();
    }));
    card.appendChild(top);

    // Siku unazochagua mwenyewe
    if (rule.days === 'custom') {
      const chips = makeElement('div', 'day-chips');
      DAY_ORDER.forEach(function (day) {
        const chip = makeElement('button', 'day-chip' + (rule.custom.indexOf(day) !== -1 ? ' is-on' : ''), DAY_NAMES[day]);
        chip.type = 'button';
        chip.addEventListener('click', function () {
          const position = rule.custom.indexOf(day);
          if (position === -1) { rule.custom.push(day); } else { rule.custom.splice(position, 1); }
          renderHours();
        });
        chips.appendChild(chip);
      });
      card.appendChild(chips);
    }

    // Saa za kufungua na kufunga
    const times = makeElement('div', 'time-row');
    [['Opens', 'from'], ['Closes', 'to']].forEach(function (pair) {
      const label = makeElement('label');
      label.appendChild(makeElement('span', '', pair[0]));
      const input = document.createElement('input');
      input.type = 'time';
      input.value = rule[pair[1]];
      input.disabled = rule.allDay;
      input.addEventListener('change', function () { rule[pair[1]] = input.value; });
      label.appendChild(input);
      times.appendChild(label);
    });
    card.appendChild(times);
    list.appendChild(card);
  });
  renderHoursStatus();
}

// Hifadhi saa za biashara (baada ya kukagua makosa)
function saveHours() {
  for (let i = 0; i < hoursDraft.length; i++) {
    const rule = hoursDraft[i];
    if (rule.days === 'custom' && rule.custom.length === 0) {
      showToast('Choose at least one day');
      return;
    }
    if (!rule.allDay && (!rule.from || !rule.to)) {
      showToast('Set the opening and closing time');
      return;
    }
    if (!rule.allDay && rule.from === rule.to) {
      showToast('Opening and closing time cannot be the same');
      return;
    }
  }
  appData.settings.store.hours = JSON.parse(JSON.stringify(hoursDraft));
  logAction('settings', 'Business hours saved', countText(hoursDraft.length, 'set', 'sets') + ' of hours');
  saveData();
  renderHoursStatus();
  showToast('Saved');
}

// ---------- USAJILI (SUBSCRIPTION) ----------

// Tarehe ya leo kwa saa ya duka: YYYY-MM-DD
function todayInStore() {
  try {
    return new Intl.DateTimeFormat('en-CA', { timeZone: appData.settings.store.timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  } catch (error) {
    return toDateValue(new Date());
  }
}

// Hali ya usajili: none | active | soon (siku 14 au chini) | expired
function subscriptionState() {
  const expires = appData.settings.store.expires;
  if (!expires) {
    return { level: 'none', text: 'No expiry date set' };
  }
  const days = Math.round((Date.parse(expires + 'T00:00:00Z') - Date.parse(todayInStore() + 'T00:00:00Z')) / 86400000);
  if (days < 0) {
    return { level: 'expired', days: days, text: 'Expired ' + countText(-days, 'day', 'days') + ' ago' };
  }
  if (days <= 14) {
    return { level: 'soon', days: days, text: days === 0 ? 'Expires today' : 'Expires in ' + countText(days, 'day', 'days') };
  }
  return { level: 'active', days: days, text: 'Active \u00b7 ' + countText(days, 'day', 'days') + ' left' };
}

function saveSubscription() {
  const store = appData.settings.store;
  const plan = document.getElementById('sub-plan').value.trim();
  const expires = document.getElementById('sub-expires').value;
  logAction('settings', 'Subscription info saved', (plan || 'no plan') + ', expires ' + (expires || 'not set'));
  store.plan = plan;
  store.expires = expires;
  saveData();
  document.getElementById('subscription-status').textContent = subscriptionState().text;
  showToast('Saved');
}

// Kikumbusho kwenye dashboard: kinaonekana usajili ukikaribia kuisha au ukishaisha
function refreshSubscriptionNotice() {
  const notice = document.getElementById('subscription-notice');
  const state = subscriptionState();
  if (state.level === 'soon') {
    notice.textContent = 'Subscription ' + state.text.toLowerCase();
    notice.className = 'notice';
    notice.hidden = false;
  } else if (state.level === 'expired') {
    notice.textContent = 'Subscription expired on ' + appData.settings.store.expires + '. Please contact your provider.';
    notice.className = 'notice is-bad';
    notice.hidden = false;
  } else {
    notice.hidden = true;
  }
}


/* =====================================================
   HII NI SETTINGS (SETTING NDOGO: BIASHARA NA MENU)
   ===================================================== */

// Andika idadi na neno sahihi: "1 item", "2 items"
function countText(count, singular, plural) {
  return count + ' ' + (count === 1 ? singular : plural);
}

/* ----- MTI WA SETTINGS (mtindo wa OSINT Framework) -----
   Kila kundi lina rangi yake (tone). Vipengele vinaonekana pale kundi linapobonyezwa. */
const SETTINGS_TREE = [
  { id: 'business', title: 'Business', tone: 'darkorange', permission: 'settings', items: [
    { id: 'details', title: 'Business details' }
  ] },
  { id: 'store', title: 'Store info', tone: 'mediumseagreen', permission: 'settings', items: [
    { id: 'details', title: 'Store details' },
    { id: 'hours', title: 'Business hours' },
    { id: 'subscription', title: 'Subscription' }
  ] },
  { id: 'payment', title: 'Payment settings', tone: 'gold', permission: 'settings', items: [
    { id: 'currency', title: 'Currency' },
    { id: 'rounding', title: 'Round-up setting' },
    { id: 'methods', title: 'Payment methods' },
    { id: 'tax', title: 'Tax' },
    { id: 'service', title: 'Service fee' },
    { id: 'packing', title: 'Packing fee' },
    { id: 'extra', title: 'Additional charge fee' },
    { id: 'discount', title: 'Discount setting' },
    { id: 'special', title: 'Special discount setting' }
  ] },
  { id: 'menu', title: 'Menu', tone: 'tomato', permission: 'settings', items: [
    { id: 'categories', title: 'Categories' },
    { id: 'items', title: 'Menu items' },
    { id: 'addons', title: 'Add-ons' },
    { id: 'modifiers', title: 'Modifiers' }
  ] },
  { id: 'security', title: 'Security', tone: 'dodgerblue', permission: 'security', items: [
    { id: 'log', title: 'Activity log' },
    { id: 'recovery', title: 'Recovery' },
    { id: 'backup', title: 'Backup' },
    { id: 'privacy', title: 'Privacy & data' }
  ] },
  { id: 'customize', title: 'Customize', tone: 'turquoise', items: [
    { id: 'background', title: 'Background' },
    { id: 'colors', title: 'Colors & style' },
    { id: 'dashboard', title: 'Dashboard & clock' }
  ] },
  { id: 'staff', title: 'Staff', tone: 'hotpink', permission: 'staff', items: [
    { id: 'accounts', title: 'Staff accounts' }
  ] },
  { id: 'account', title: 'Account', tone: 'mediumpurple', items: [
    { id: 'profile', title: 'Profile & log out' }
  ] }
];

// Majina ya zamani ya anwani bado yanafanya kazi (mfano #settings/tax)
const SETTINGS_ALIASES = {
  business: ['business', 'details'], tax: ['payment', 'tax'], categories: ['menu', 'categories'],
  items: ['menu', 'items'], log: ['security', 'log'], recovery: ['security', 'recovery'],
  backup: ['security', 'backup'], privacy: ['security', 'privacy']
};

// Makundi ambayo mtumiaji ana ruhusa nayo (Account inaonekana kwa wote)
function visibleSettingsGroups() {
  return SETTINGS_TREE.filter(function (group) { return !group.permission || can(group.permission); });
}

// Geuza anwani (kundi/kipengele) kuwa njia sahihi, au tupu kama haijulikani
function resolveSettingsPath(first, second) {
  let group = first;
  let item = second;
  if (SETTINGS_ALIASES[first] && !SETTINGS_TREE.some(function (entry) { return entry.id === first; })) {
    group = SETTINGS_ALIASES[first][0];
    item = SETTINGS_ALIASES[first][1];
  }
  const found = visibleSettingsGroups().find(function (entry) { return entry.id === group; });
  if (!found) {
    return { group: '', item: '' };
  }
  const validItem = found.items.some(function (entry) { return entry.id === item; });
  return { group: group, item: validItem ? item : '' };
}

let settingsGroup = '';        // kundi lililofunguliwa
let settingsItem = '';         // kipengele kilichochaguliwa
let treeShown = {};            // vitu vilivyoonekana kwenye mti mara ya mwisho (vipya vinaingia kwa uhuishaji)
let lastPageKey = '';          // feature iliyoonekana mara ya mwisho

const TREE_ROW = 40;           // urefu wa kila safu ya mti
const TREE_COLUMN = 200;       // umbali kati ya safu ya mti na inayofuata

// Tengeneza kipengele cha SVG chenye sifa zake
function svgElement(tag, attributes) {
  const element = document.createElementNS('http://www.w3.org/2000/svg', tag);
  Object.keys(attributes || {}).forEach(function (name) {
    element.setAttribute(name, attributes[name]);
  });
  return element;
}

// Panga mti: kila jani linapata safu yake, mzazi yuko katikati ya watoto wake
function layoutTree(node, counter) {
  if (node.children.length === 0) {
    node.row = counter.next++;
    return;
  }
  node.children.forEach(function (child) { layoutTree(child, counter); });
  node.row = (node.children[0].row + node.children[node.children.length - 1].row) / 2;
}

// Chora mti wa Settings: Settings -> makundi -> vipengele vya kundi lililofunguliwa
function renderSettingsTree() {
  const svg = document.getElementById('settings-tree');
  svg.innerHTML = '';

  const root = { id: 'root', label: 'Settings', depth: 0, tone: 'white', hash: '#settings', children: [] };
  visibleSettingsGroups().forEach(function (group) {
    const node = { id: group.id, label: group.title, depth: 1, tone: group.tone, isGroup: true, children: [],
                   hash: settingsGroup === group.id ? '#settings' : '#settings/' + group.id };   // kubonyeza kundi lililo wazi kunalifunga
    if (settingsGroup === group.id) {
      group.items.forEach(function (item) {
        node.children.push({ id: group.id + '/' + item.id, label: item.title, depth: 2, tone: group.tone, children: [],
                             itemId: item.id, hash: '#settings/' + group.id + '/' + item.id });
      });
    }
    root.children.push(node);
  });

  const counter = { next: 0 };
  layoutTree(root, counter);

  // Skrini ndogo (simu): mpangilio mwembamba bila neno la "Settings" la mwanzo, ili vipengele vyote vionekane
  const compact = window.matchMedia('(max-width: 900px)').matches;
  const column = compact ? 160 : TREE_COLUMN;
  const left = 20;
  const top = 26;
  const width = compact ? left + column + 210 : left + TREE_COLUMN * 2 + 250;
  svg.setAttribute('class', 'settings-tree' + (compact ? ' is-compact' : ''));
  const height = top * 2 + Math.max(counter.next - 1, 0) * TREE_ROW + 10;
  svg.setAttribute('width', width);
  svg.setAttribute('height', height);
  svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);

  const position = function (node) {
    return { x: left + (compact ? node.depth - 1 : node.depth) * column, y: top + node.row * TREE_ROW };
  };
  const nodes = [];
  const links = svgElement('g');
  const shown = {};

  // Kusanya vitu vyote vinavyoonekana na uhusiano wa mzazi na mtoto (mistari inachorwa baadaye)
  const edges = [];
  const walk = function (parent) {
    parent.children.forEach(function (child) {
      edges.push({ parent: parent, child: child });
      nodes.push(child);
      walk(child);
    });
  };
  walk(root);
  if (!compact) {
    nodes.unshift(root);   // kwenye simu "Settings" ya mwanzo haionyeshwi
  }
  svg.appendChild(links);

  // Vitone na maneno
  nodes.forEach(function (node) {
    const spot = position(node);
    const isOpen = node.id === 'root' || node.id === settingsGroup;
    const isSelected = !!node.itemId && node.itemId === settingsItem && settingsGroup + '/' + node.itemId === node.id;
    shown[node.id] = true;

    const group = svgElement('g', {
      class: 'tree-node' + (node.id === 'root' ? ' is-root' : '') + (isOpen ? ' is-open' : '') + (isSelected ? ' is-selected' : '') +
             (treeShown[node.id] ? '' : ' is-new'),
      transform: 'translate(' + spot.x + ' ' + spot.y + ')',
      style: '--tone: ' + node.tone,
      role: 'treeitem',
      tabindex: '0'
    });
    group.appendChild(svgElement('rect', { class: 'tree-hit', x: -14, y: -18, width: 244, height: 36 }));
    group.appendChild(svgElement('circle', { class: 'tree-dot', r: node.id === 'root' ? 8 : 7 }));
    const label = svgElement('text', { class: 'tree-label', x: 16, y: 5 });
    label.textContent = node.label;
    group.appendChild(label);

    const go = function () { window.location.hash = node.hash; };
    group.addEventListener('click', go);
    group.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        go();
      }
    });
    svg.appendChild(group);
  });

  // Mistari inaanzia mwisho wa neno la mzazi (haipiti juu ya neno) na kuishia kwenye kitone cha mtoto
  const labelEnd = {};
  svg.querySelectorAll('.tree-node').forEach(function (element, index) {
    const text = element.querySelector('.tree-label');
    const width = text.getComputedTextLength() || text.textContent.length * 9;
    labelEnd[nodes[index].id] = position(nodes[index]).x + 16 + width + 10;
  });
  edges.forEach(function (edge) {
    if (compact && edge.parent.id === 'root') {
      return;
    }
    const fromX = labelEnd[edge.parent.id];
    const fromY = position(edge.parent).y;
    const to = position(edge.child);
    const middle = (fromX + to.x) / 2;
    const isPath = edge.child.id === settingsGroup || (settingsItem && edge.child.id === settingsGroup + '/' + settingsItem);
    links.appendChild(svgElement('path', {
      d: 'M' + fromX + ' ' + fromY + ' C' + middle + ' ' + fromY + ' ' + middle + ' ' + to.y + ' ' + (to.x - 11) + ' ' + to.y,
      class: 'tree-link' + (isPath ? ' is-path' : '') + (treeShown[edge.child.id] ? '' : ' is-new')
    }));
  });

  treeShown = shown;
}

// Onyesha Settings: mti upande wa kushoto, feature upande wa kulia
function renderSettings(groupId, itemId) {
  settingsGroup = groupId;
  settingsItem = itemId;
  const group = visibleSettingsGroups().find(function (entry) { return entry.id === groupId; });
  const item = group ? group.items.find(function (entry) { return entry.id === itemId; }) : null;

  // Ngazi: 1 = mti tu, 2 = kundi limefunguliwa, 3 = feature (kwenye simu feature inachukua skrini nzima)
  document.getElementById('settings-shell').dataset.level = item ? 3 : (group ? 2 : 1);
  document.getElementById('settings-back-label').textContent = item ? group.title : (group ? 'Settings' : 'Home');

  const hint = document.getElementById('settings-hint');
  hint.hidden = !!item;
  hint.textContent = group ? 'Choose a setting from ' + group.title + ' on the left.' : 'Click a section on the left to open it.';
  document.getElementById('content-title').hidden = !item;
  document.getElementById('content-title').textContent = item ? item.title : '';

  // Feature moja tu inaonekana; inaingia kwa kuteleza ikibadilika
  const pageKey = item ? groupId + '/' + itemId : '';
  const previousKey = lastPageKey;
  document.querySelectorAll('.settings-page').forEach(function (page) {
    const show = page.dataset.page === pageKey;
    if (show && pageKey !== lastPageKey) {
      page.className = 'settings-page enter-forward';
    }
    page.hidden = !show;
  });
  lastPageKey = pageKey;

  // Ukifungua Business hours, anza na nakala ya saa zilizohifadhiwa (unahariri nakala, kisha unabonyeza Save)
  if (pageKey === 'store/hours' && previousKey !== 'store/hours') {
    hoursDraft = JSON.parse(JSON.stringify(appData.settings.store.hours));
  }

  fillSettingsForms();
  renderHours();
  renderMenuSettings();
  renderPaymentLists();
  if (can('staff')) {
    renderStaffSettings();
  }
  renderCustomizeSettings();
  renderSecurity();        // logi, recovery na wasifu
  renderSettingsTree();
  if (!item) {
    window.scrollTo(0, 0);
  }
}

// Kitufe cha kurudi: feature -> kundi, kundi -> mti, mti -> dashboard
function settingsBack() {
  if (settingsItem) {
    window.location.hash = '#settings/' + settingsGroup;
  } else if (settingsGroup) {
    window.location.hash = '#settings';
  } else {
    window.location.hash = '#dashboard';
  }
}

// Wasifu: jina la kampuni, email na muda wa kutolewa nje
function refreshSettingsSummaries() {
  const account = getCurrentAccount();
  document.getElementById('profile-name').textContent = account.companyName;
  document.getElementById('profile-email').textContent = account.email;
  document.getElementById('profile-role').textContent = roleLabel(account);
  document.getElementById('profile-access').textContent = account.role === 'owner'
    ? 'Full access. You are the boss and you see everything everyone does.'
    : account.permissions.map(function (key) { return PERMISSIONS[key]; }).join(' \u00b7 ');
  document.getElementById('idle-value').textContent = IDLE_MINUTES + ' minutes';
}

// Jaza fomu zote za Settings kwa thamani za sasa
function fillSettingsForms() {
  const settings = appData.settings;
  document.getElementById('set-business').value = settings.businessName;
  document.getElementById('set-tin').value = settings.tin;
  document.getElementById('set-footer').value = settings.footer;
  document.getElementById('set-nonfiscal').checked = settings.nonFiscal !== false;

  document.getElementById('set-currency').value = settings.currency;
  document.getElementById('set-decimals').value = String(settings.decimals);
  document.getElementById('set-round-to').value = String(settings.roundTo);
  document.getElementById('set-round-mode').value = settings.roundMode;
  document.getElementById('set-tax-name').value = settings.taxName;
  document.getElementById('set-tax').value = settings.taxPercent;
  document.getElementById('set-tax-mode').value = settings.taxMode;
  document.getElementById('set-service').value = settings.servicePercent;
  document.getElementById('set-service-applies').value = settings.serviceApplies;
  document.getElementById('set-packing-on').checked = settings.packing.enabled;
  document.getElementById('set-packing-mode').value = settings.packing.mode;
  document.getElementById('set-packing-amount').value = settings.packing.amount;
  document.getElementById('set-disc-on').checked = settings.discountEnabled;
  document.getElementById('set-disc-presets').value = settings.discountPresets.join(', ');
  document.getElementById('set-disc-limit').value = settings.discountLimit;
  updateCurrencyPreview();
  updateRoundingPreview();
  fillStoreForms();
}

// ---------- MFANO WA SARAFU NA KUZUNGUSHA ----------

function updateCurrencyPreview() {
  const currency = document.getElementById('set-currency').value.trim() || 'TZS';
  const decimals = Number(document.getElementById('set-decimals').value);
  document.getElementById('currency-preview').textContent = 'Example: ' + currency + ' ' +
    (12500).toLocaleString('en-US', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
}

function updateRoundingPreview() {
  const step = Number(document.getElementById('set-round-to').value);
  const mode = document.getElementById('set-round-mode').value;
  const sample = 12213;
  document.getElementById('rounding-preview').textContent = step
    ? 'Example: ' + money(sample) + ' becomes ' + money(roundWith(sample, step, mode))
    : 'Totals are not rounded.';
}

// ---------- KUHIFADHI (kila kinachoathiri pesa kinaandikwa kwenye logi) ----------

function saveBusinessDetails() {
  const settings = appData.settings;
  const nonFiscal = document.getElementById('set-nonfiscal').checked;
  const changes = [];
  if (nonFiscal !== (settings.nonFiscal !== false)) { changes.push('non-fiscal line ' + (nonFiscal ? 'on' : 'off')); }

  settings.businessName = document.getElementById('set-business').value.trim();
  settings.tin = document.getElementById('set-tin').value.trim();
  settings.footer = document.getElementById('set-footer').value.trim();
  settings.nonFiscal = nonFiscal;

  logAction('settings', 'Business details saved', changes.join(', '));
  saveData();
  showToast('Saved');
}

function saveCurrency() {
  const settings = appData.settings;
  const currency = document.getElementById('set-currency').value.trim() || 'TZS';
  const decimals = Number(document.getElementById('set-decimals').value);
  logAction('money', 'Currency saved', settings.currency + '/' + settings.decimals + ' -> ' + currency + '/' + decimals);
  settings.currency = currency;
  settings.decimals = decimals;
  saveData();
  showToast('Saved');
}

function saveRounding() {
  const settings = appData.settings;
  const roundTo = Number(document.getElementById('set-round-to').value);
  const roundMode = document.getElementById('set-round-mode').value;
  logAction('money', 'Round-up saved', (settings.roundTo || 'none') + ' -> ' + (roundTo || 'none') + ' ' + roundMode);
  settings.roundTo = roundTo;
  settings.roundMode = roundMode;
  saveData();
  showToast('Saved');
}

function saveTax() {
  const settings = appData.settings;
  const percent = Math.min(100, Math.max(0, Number(document.getElementById('set-tax').value) || 0));
  const name = document.getElementById('set-tax-name').value.trim() || 'Tax';
  const mode = document.getElementById('set-tax-mode').value;
  logAction('money', 'Tax saved', settings.taxPercent + '% ' + settings.taxMode + ' -> ' + percent + '% ' + mode);
  settings.taxName = name;
  settings.taxPercent = percent;
  settings.taxMode = mode;
  saveData();
  showToast('Saved');
}

function saveService() {
  const settings = appData.settings;
  const percent = Math.min(100, Math.max(0, Number(document.getElementById('set-service').value) || 0));
  const applies = document.getElementById('set-service-applies').value;
  logAction('money', 'Service fee saved', settings.servicePercent + '% -> ' + percent + '% on ' + applies);
  settings.servicePercent = percent;
  settings.serviceApplies = applies;
  saveData();
  showToast('Saved');
}

function savePacking() {
  const settings = appData.settings;
  settings.packing = {
    enabled: document.getElementById('set-packing-on').checked,
    mode: document.getElementById('set-packing-mode').value,
    amount: Math.max(0, Number(document.getElementById('set-packing-amount').value) || 0)
  };
  logAction('money', 'Packing fee saved', settings.packing.enabled ? settings.packing.amount + ' ' + settings.packing.mode : 'off');
  saveData();
  showToast('Saved');
}

function saveDiscountSettings() {
  const settings = appData.settings;
  // Vitufe vya haraka: namba 1 hadi 100 zisizojirudia (hadi 6)
  const presets = [];
  document.getElementById('set-disc-presets').value.split(',').forEach(function (part) {
    const value = Number(part.trim());
    if (value > 0 && value <= 100 && presets.indexOf(value) === -1 && presets.length < 6) {
      presets.push(value);
    }
  });
  settings.discountEnabled = document.getElementById('set-disc-on').checked;
  settings.discountPresets = presets;
  settings.discountLimit = Math.min(100, Math.max(0, Number(document.getElementById('set-disc-limit').value)));
  if (isNaN(settings.discountLimit)) {
    settings.discountLimit = 100;
  }
  logAction('money', 'Discount setting saved', (settings.discountEnabled ? 'on' : 'off') + ', password above ' + settings.discountLimit + '%');
  saveData();
  fillSettingsForms();
  showToast('Saved');
}

// ---------- ORODHA ZA PAYMENT (njia za malipo, ada nyingine, punguzo maalum) ----------

// Kiwashio kidogo (switch) kwa safu za orodha
function makeSwitch(checked, onChange) {
  const label = makeElement('label', 'switch');
  const input = document.createElement('input');
  input.type = 'checkbox';
  input.checked = checked;
  input.addEventListener('change', function () { onChange(input.checked, input); });
  label.appendChild(input);
  label.appendChild(makeElement('span', 'slider'));
  return label;
}

// Safu ya orodha: jina, maelezo madogo na vidhibiti
function settingRow(title, sub, controls) {
  const row = makeElement('div', 'list-row');
  const info = makeElement('span', 'grow', title);
  if (sub) {
    info.appendChild(makeElement('small', '', '  ' + sub));
  }
  row.appendChild(info);
  controls.forEach(function (control) { row.appendChild(control); });
  return row;
}

function miniButton(text, onClick) {
  const button = makeElement('button', 'mini-button', text);
  button.type = 'button';
  button.addEventListener('click', onClick);
  return button;
}

// ---------- STAFF (OWNER TU) ----------

// Wafanyakazi wa biashara hii (si owner)
function staffAccounts() {
  return getAccounts().filter(function (account) {
    return account.businessEmail === currentAccount.businessEmail && account.role !== 'owner';
  });
}

// Jina la ruhusa zilizoongezwa/kuondolewa kati ya orodha mbili (kwa logi)
function permissionChanges(before, after) {
  const added = after.filter(function (key) { return before.indexOf(key) === -1; });
  const removed = before.filter(function (key) { return after.indexOf(key) === -1; });
  return (added.length ? '+' + added.join(',') : '') + (removed.length ? ' -' + removed.join(',') : '');
}

function renderStaffSettings() {
  const staff = staffAccounts();
  const pendingList = document.getElementById('pending-list');
  const staffList = document.getElementById('staff-list');
  pendingList.innerHTML = '';
  staffList.innerHTML = '';

  const pending = staff.filter(function (account) { return account.status === 'pending'; });
  const team = staff.filter(function (account) { return account.status !== 'pending'; });
  if (pending.length === 0) {
    pendingList.appendChild(makeElement('p', 'list-empty', 'No requests waiting.'));
  }
  if (team.length === 0) {
    staffList.appendChild(makeElement('p', 'list-empty', 'No staff yet. Add your first one below.'));
  }

  // Maombi yanayosubiri idhini
  pending.forEach(function (account) {
    pendingList.appendChild(settingRow(account.email, roleLabel(account) + ' \u00b7 ' + formatTime(account.createdAt), [
      miniButton('Reject', function () { setStaffStatus(account.email, 'disabled', 'Staff request rejected'); }),
      miniButton('Approve', function () { setStaffStatus(account.email, 'active', 'Staff approved'); })
    ]));
  });

  // Timu: ruhusa, kuweka upya password na kuwasha/kuzima
  team.forEach(function (account) {
    staffList.appendChild(settingRow(account.email, roleLabel(account) + (account.status === 'disabled' ? ' \u00b7 disabled' : ''), [
      miniButton('Access', function () { openStaffModal(account.email); }),
      miniButton('New password', function () {
        const text = window.prompt('New temporary password for ' + account.email + ' (at least 6 characters)');
        if (text !== null && text.length >= 6) {
          setAccountPassword(account.email, text).then(function () {
            logAction('security', 'Staff password reset', account.email);
            showToast('Password changed');
          });
        } else if (text !== null) {
          showToast('Password must be at least 6 characters');
        }
      }),
      makeSwitch(account.status === 'active', function (checked) {
        setStaffStatus(account.email, checked ? 'active' : 'disabled', checked ? 'Staff turned on' : 'Staff turned off');
      })
    ]));
  });
}

// Badilisha hali ya akaunti ya mfanyakazi (active/disabled) na uandike kwenye logi
function setStaffStatus(email, status, action) {
  const accounts = getAccounts();
  const account = accounts.find(function (entry) { return entry.email === email; });
  account.status = status;
  saveAccounts(accounts);
  logAction('security', action, email);
  renderStaffSettings();
}

let editingStaff = '';   // email ya mfanyakazi anayebadilishwa ruhusa zake

function openStaffModal(email) {
  const account = getAccounts().find(function (entry) { return entry.email === email; });
  editingStaff = email;
  document.getElementById('staff-modal-title').textContent = account.email;
  document.getElementById('staff-modal-role-field').hidden = account.role !== 'custom';
  document.getElementById('staff-modal-role').value = account.roleName;

  const box = document.getElementById('staff-permissions');
  box.innerHTML = '';
  Object.keys(PERMISSIONS).forEach(function (key) {
    if (key === 'staff' || key === 'security') {
      // Ruhusa hizi mbili ni za owner peke yake isipokuwa umemchagua mwenyewe: zinaonyeshwa kama chaguo
    }
    const row = makeElement('label', 'option-row');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.checked = account.permissions.indexOf(key) !== -1;
    input.dataset.permission = key;
    row.appendChild(input);
    row.appendChild(makeElement('span', '', PERMISSIONS[key]));
    box.appendChild(row);
  });
  openModal('staff-modal');
}

function saveStaffAccess() {
  const accounts = getAccounts();
  const account = accounts.find(function (entry) { return entry.email === editingStaff; });
  const before = account.permissions.slice();
  account.permissions = Array.prototype.slice.call(document.querySelectorAll('#staff-permissions input:checked'))
    .map(function (input) { return input.dataset.permission; });
  if (account.role === 'custom') {
    account.roleName = document.getElementById('staff-modal-role').value.trim() || 'Staff';
  }
  saveAccounts(accounts);
  logAction('security', 'Staff access changed', account.email + ' ' + permissionChanges(before, account.permissions));
  closeModal('staff-modal');
  renderStaffSettings();
  showToast('Saved');
}

function renderPaymentLists() {
  const settings = appData.settings;

  // Njia za malipo: washa/zima na ubadilishe jina
  const methodList = document.getElementById('method-list');
  methodList.innerHTML = '';
  settings.paymentMethods.forEach(function (method) {
    methodList.appendChild(settingRow(method.name, method.isCash ? 'cash, gives change' : '', [
      miniButton('Rename', function () {
        const name = window.prompt('Payment method name', method.name);
        if (name !== null && name.trim() !== '') {
          logAction('money', 'Payment method renamed', method.name + ' -> ' + name.trim());
          method.name = name.trim();
          saveData();
          renderPaymentLists();
        }
      }),
      makeSwitch(method.enabled, function (checked, input) {
        if (!checked && enabledMethods().length === 1) {
          input.checked = true;                       // angalau njia moja lazima ibaki
          showToast('At least one method must stay on');
          return;
        }
        method.enabled = checked;
        logAction('money', 'Payment method ' + (checked ? 'turned on' : 'turned off'), method.name);
        saveData();
      })
    ]));
  });

  // Ada nyingine
  const extraList = document.getElementById('extra-list');
  extraList.innerHTML = '';
  if (settings.extraCharges.length === 0) {
    extraList.appendChild(makeElement('p', 'list-empty', 'No additional charges yet.'));
  }
  const appliesNames = { all: 'all orders', 'dine-in': 'dine-in', takeaway: 'takeaway', delivery: 'delivery' };
  settings.extraCharges.forEach(function (charge) {
    const value = charge.type === 'percent' ? charge.value + '%' : money(charge.value);
    extraList.appendChild(settingRow(charge.name, value + ' on ' + appliesNames[charge.applies], [
      miniButton('Delete', function () {
        if (window.confirm('Delete the charge "' + charge.name + '"?')) {
          moveToTrash('charge', 'Charge: ' + charge.name, charge, {});
          settings.extraCharges = settings.extraCharges.filter(function (other) { return other.id !== charge.id; });
          logAction('delete', 'Additional charge deleted', charge.name);
          saveData();
          renderPaymentLists();
        }
      }),
      makeSwitch(charge.enabled, function (checked) {
        charge.enabled = checked;
        logAction('money', 'Additional charge ' + (checked ? 'turned on' : 'turned off'), charge.name);
        saveData();
      })
    ]));
  });

  // Punguzo maalum
  const specialList = document.getElementById('special-list');
  specialList.innerHTML = '';
  if (settings.specialDiscounts.length === 0) {
    specialList.appendChild(makeElement('p', 'list-empty', 'No special discounts yet.'));
  }
  settings.specialDiscounts.forEach(function (special) {
    const value = special.type === 'percent' ? special.value + '%' : money(special.value);
    specialList.appendChild(settingRow(special.name, value, [
      miniButton('Delete', function () {
        if (window.confirm('Delete the special discount "' + special.name + '"?')) {
          moveToTrash('special', 'Special discount: ' + special.name, special, {});
          settings.specialDiscounts = settings.specialDiscounts.filter(function (other) { return other.id !== special.id; });
          logAction('delete', 'Special discount deleted', special.name);
          saveData();
          renderPaymentLists();
        }
      }),
      makeSwitch(special.enabled, function (checked) {
        special.enabled = checked;
        logAction('money', 'Special discount ' + (checked ? 'turned on' : 'turned off'), special.name);
        saveData();
      })
    ]));
  });
}

// Menu: kategoria na vitu
// Add-ons na modifiers: orodha zao kwenye Settings > Menu
function renderExtrasSettings() {
  const addonList = document.getElementById('addon-list');
  addonList.innerHTML = '';
  if (appData.addons.length === 0) {
    addonList.appendChild(makeElement('p', 'list-empty', 'No add-ons yet.'));
  }
  appData.addons.forEach(function (addon) {
    addonList.appendChild(settingRow(addon.name, money(addon.price), [
      miniButton('Edit', function () {
        const name = window.prompt('Add-on name', addon.name);
        if (name === null || name.trim() === '') { return; }
        const priceText = window.prompt('Price', addon.price);
        const price = Number(priceText);
        if (priceText === null || priceText.trim() === '' || !(price >= 0)) { return; }
        if (price !== addon.price) {
          logAction('money', 'Add-on price changed', addon.name + ': ' + money(addon.price) + ' -> ' + money(price));
        }
        addon.name = name.trim();
        addon.price = price;
        saveData();
        renderExtrasSettings();
      }),
      miniButton('Delete', function () {
        if (window.confirm('Delete the add-on "' + addon.name + '"?')) {
          moveToTrash('addon', 'Add-on: ' + addon.name, addon, {});
          appData.addons = appData.addons.filter(function (other) { return other.id !== addon.id; });
          logAction('delete', 'Add-on deleted', addon.name);
          saveData();
          renderExtrasSettings();
        }
      })
    ]));
  });

  const modifierList = document.getElementById('modifier-list');
  modifierList.innerHTML = '';
  if (appData.modifiers.length === 0) {
    modifierList.appendChild(makeElement('p', 'list-empty', 'No modifiers yet.'));
  }
  appData.modifiers.forEach(function (modifier) {
    modifierList.appendChild(settingRow(modifier.name, '', [
      miniButton('Delete', function () {
        if (window.confirm('Delete the modifier "' + modifier.name + '"?')) {
          moveToTrash('modifier', 'Modifier: ' + modifier.name, modifier, {});
          appData.modifiers = appData.modifiers.filter(function (other) { return other.id !== modifier.id; });
          logAction('delete', 'Modifier deleted', modifier.name);
          saveData();
          renderExtrasSettings();
        }
      })
    ]));
  });
}

function renderMenuSettings() {
  renderExtrasSettings();
  // Orodha ya kategoria kwenye fomu ya kitu kipya
  const select = document.getElementById('item-category');
  select.innerHTML = '';
  const none = makeElement('option', '', 'No category');
  none.value = '';
  select.appendChild(none);
  appData.categories.forEach(function (category) {
    const option = makeElement('option', '', category.name);
    option.value = category.id;
    select.appendChild(option);
  });

  // Kategoria
  const categoryList = document.getElementById('category-list');
  categoryList.innerHTML = '';
  if (appData.categories.length === 0) {
    categoryList.appendChild(makeElement('p', 'list-empty', 'No categories yet (optional).'));
  }
  appData.categories.forEach(function (category) {
    const count = appData.items.filter(function (item) { return item.categoryId === category.id; }).length;
    const row = makeElement('div', 'list-row');
    row.appendChild(makeElement('span', 'grow', category.name));
    row.appendChild(makeElement('small', '', count + ' items'));
    const remove = makeElement('button', 'mini-button', 'Delete');
    remove.type = 'button';
    remove.addEventListener('click', function () { deleteCategory(category.id); });
    row.appendChild(remove);
    categoryList.appendChild(row);
  });

  // Vitu
  const itemList = document.getElementById('item-list');
  itemList.innerHTML = '';
  if (appData.items.length === 0) {
    itemList.appendChild(makeElement('p', 'list-empty', 'No items yet. Add your first one above.'));
  }
  appData.items.forEach(function (item) {
    const category = appData.categories.find(function (c) { return c.id === item.categoryId; });
    const row = makeElement('div', 'list-row');

    // Picha ndogo ya bidhaa (au mraba tupu)
    const thumb = makeElement(itemImages[item.id] ? 'img' : 'span', 'thumb');
    if (itemImages[item.id]) {
      thumb.src = itemImages[item.id];
      thumb.alt = item.name;
    }
    row.appendChild(thumb);

    const info = makeElement('span', 'grow', item.name);
    info.appendChild(makeElement('small', '', '  ' + (category ? category.name : 'No category')));
    row.appendChild(info);
    row.appendChild(makeElement('span', '', money(item.price)));

    const toggle = makeElement('button', 'mini-button', item.available ? 'Available' : 'Sold out');
    toggle.type = 'button';
    toggle.addEventListener('click', function () {
      item.available = !item.available;
      logAction('settings', 'Item availability changed', item.name + ': ' + (item.available ? 'available' : 'sold out'));
      saveData();
      renderMenuSettings();
    });
    row.appendChild(toggle);

    // Weka au badilisha picha; "No photo" inaondoa picha
    const picker = document.createElement('input');
    picker.type = 'file';
    picker.accept = 'image/*';
    picker.hidden = true;
    picker.addEventListener('change', async function () {
      if (picker.files[0]) {
        itemImages[item.id] = await fileToThumbnail(picker.files[0]);
        saveImages();
        logAction('settings', 'Item photo changed', item.name);
        renderMenuSettings();
      }
    });
    row.appendChild(picker);
    row.appendChild(miniButton('Photo', function () { picker.click(); }));
    if (itemImages[item.id]) {
      row.appendChild(miniButton('No photo', function () {
        delete itemImages[item.id];
        saveImages();
        logAction('settings', 'Item photo removed', item.name);
        renderMenuSettings();
      }));
    }

    const edit = makeElement('button', 'mini-button', 'Edit');
    edit.type = 'button';
    edit.addEventListener('click', function () { editItem(item); });
    row.appendChild(edit);

    const remove = makeElement('button', 'mini-button', 'Delete');
    remove.type = 'button';
    remove.addEventListener('click', function () { deleteItem(item.id); });
    row.appendChild(remove);

    itemList.appendChild(row);
  });
}

// Badilisha jina na bei ya kitu (mabadiliko ya bei yanaandikwa kwenye logi)
function editItem(item) {
  const name = window.prompt('Item name', item.name);
  if (name === null || name.trim() === '') {
    return;
  }
  const priceText = window.prompt('Price', item.price);
  const price = Number(priceText);
  if (priceText === null || priceText.trim() === '' || !(price >= 0)) {
    return;
  }
  if (price !== item.price) {
    logAction('money', 'Menu price changed', item.name + ': ' + money(item.price) + ' -> ' + money(price));
  }
  item.name = name.trim();
  item.price = price;
  saveData();
  renderMenuSettings();
}

// Futa kitu: kinaenda Recovery, hakipotei
function deleteItem(itemId) {
  const item = appData.items.find(function (other) { return other.id === itemId; });
  if (item && window.confirm('Delete "' + item.name + '" from the menu?')) {
    moveToTrash('item', 'Menu item: ' + item.name, item, {});
    appData.items = appData.items.filter(function (other) { return other.id !== itemId; });
    logAction('delete', 'Menu item deleted', item.name);
    saveData();
    renderMenuSettings();
  }
}

function deleteCategory(categoryId) {
  const category = appData.categories.find(function (other) { return other.id === categoryId; });
  if (category && window.confirm('Delete category "' + category.name + '"? Its items stay on the menu.')) {
    moveToTrash('category', 'Category: ' + category.name, category, {});
    appData.categories = appData.categories.filter(function (other) { return other.id !== categoryId; });
    logAction('delete', 'Category deleted', category.name);
    saveData();
    renderMenuSettings();
  }
}

function setupSettings() {
  document.getElementById('settings-back').addEventListener('click', settingsBack);
  window.addEventListener('resize', function () {
    if (document.body.dataset.view === 'settings') {
      renderSettingsTree();
    }
  });
  document.getElementById('settings-logout').addEventListener('click', logout);

  // Fomu za Business na Payment settings: kila moja ina kitendo chake cha kuhifadhi
  [['business-form', saveBusinessDetails], ['currency-form', saveCurrency], ['rounding-form', saveRounding],
   ['tax-form', saveTax], ['service-form', saveService], ['packing-form', savePacking],
   ['discount-settings-form', saveDiscountSettings]].forEach(function (pair) {
    document.getElementById(pair[0]).addEventListener('submit', function (event) {
      event.preventDefault();
      pair[1]();
    });
  });

  // Mfano unabadilika mtu anapobadilisha chaguo
  ['set-currency', 'set-decimals'].forEach(function (id) {
    document.getElementById(id).addEventListener('input', updateCurrencyPreview);
  });
  ['set-round-to', 'set-round-mode'].forEach(function (id) {
    document.getElementById(id).addEventListener('input', updateRoundingPreview);
  });

  // Staff: kuongeza mfanyakazi, ruhusa zake na kubadilisha password yako mwenyewe
  const staffRole = document.getElementById('staff-role');
  ROLE_OPTIONS.forEach(function (option) {
    if (option[0] !== 'owner') {
      staffRole.appendChild(makeElement('option', '', option[1])).value = option[0];
    }
  });
  staffRole.addEventListener('change', function () {
    document.getElementById('staff-role-name').hidden = staffRole.value !== 'custom';
  });
  document.getElementById('staff-form').addEventListener('submit', async function (event) {
    event.preventDefault();
    const password = document.getElementById('staff-password').value;
    if (password.length < 6) {
      showToast('Password must be at least 6 characters');
      return;
    }
    const result = await registerAccount({
      role: staffRole.value, roleName: document.getElementById('staff-role-name').value,
      ownerEmail: currentAccount.businessEmail, email: document.getElementById('staff-email').value,
      password: password, autoApprove: true
    });
    if (!result.ok) {
      showToast(result.message);
      return;
    }
    document.getElementById('staff-form').reset();
    document.getElementById('staff-role-name').hidden = true;
    renderStaffSettings();
    showToast('Staff added');
  });
  document.getElementById('staff-modal-cancel').addEventListener('click', function () { closeModal('staff-modal'); });
  document.getElementById('staff-modal-form').addEventListener('submit', function (event) {
    event.preventDefault();
    saveStaffAccess();
  });
  document.getElementById('password-change-form').addEventListener('submit', async function (event) {
    event.preventDefault();
    const current = document.getElementById('pw-current').value;
    const next = document.getElementById('pw-new').value;
    if (!(await verifyPassword(currentUser, current))) {
      logAction('security', 'Password check failed');
      showToast('Current password is wrong');
      return;
    }
    await setAccountPassword(currentUser, next);
    logAction('security', 'Password changed');
    document.getElementById('password-change-form').reset();
    showToast('Password changed');
  });

  // Store info: taarifa za duka, saa za biashara na usajili
  document.getElementById('store-form').addEventListener('submit', function (event) {
    event.preventDefault();
    saveStoreDetails();
  });
  document.getElementById('store-locate').addEventListener('click', useMyLocation);
  ['store-lat', 'store-lng'].forEach(function (id) {
    document.getElementById(id).addEventListener('input', updateMapLink);
  });
  document.getElementById('store-country').addEventListener('change', function () {
    // Nchi ikibadilika, saa na msimbo wa simu vinabadilika pamoja nayo (unaweza kurekebisha saa baadaye)
    const country = countryByName(document.getElementById('store-country').value);
    document.getElementById('store-timezone').value = country.zone;
    document.getElementById('store-phone').placeholder = country.dial + ' 7XX XXX XXX';
  });
  document.getElementById('hours-add').addEventListener('click', function () {
    hoursDraft.push({ id: makeId(), days: 'everyday', custom: [1, 2, 3, 4, 5], allDay: false, from: '08:00', to: '22:00' });
    renderHours();
  });
  document.getElementById('hours-save').addEventListener('click', saveHours);
  document.getElementById('subscription-form').addEventListener('submit', function (event) {
    event.preventDefault();
    saveSubscription();
  });

  // Kuongeza njia ya malipo
  document.getElementById('method-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('method-name').value.trim();
    if (name !== '') {
      appData.settings.paymentMethods.push({ id: makeId(), name: name, enabled: true, isCash: document.getElementById('method-cash').checked });
      logAction('money', 'Payment method added', name);
      saveData();
      document.getElementById('method-form').reset();
      renderPaymentLists();
    }
  });

  // Kuongeza ada nyingine
  document.getElementById('extra-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('extra-name').value.trim();
    const value = Number(document.getElementById('extra-value').value);
    if (name !== '' && value > 0) {
      appData.settings.extraCharges.push({
        id: makeId(), name: name, type: document.getElementById('extra-type').value, value: value,
        applies: document.getElementById('extra-applies').value, enabled: true
      });
      logAction('money', 'Additional charge added', name + ' ' + value);
      saveData();
      document.getElementById('extra-form').reset();
      renderPaymentLists();
    }
  });

  // Kuongeza punguzo maalum
  document.getElementById('special-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('special-name').value.trim();
    const type = document.getElementById('special-type').value;
    const value = Number(document.getElementById('special-value').value);
    if (name !== '' && value > 0) {
      appData.settings.specialDiscounts.push({ id: makeId(), name: name, type: type, value: type === 'percent' ? Math.min(100, value) : value, enabled: true });
      logAction('money', 'Special discount added', name + ' ' + value + (type === 'percent' ? '%' : ''));
      saveData();
      document.getElementById('special-form').reset();
      renderPaymentLists();
    }
  });

  // Kuongeza add-on na modifier
  document.getElementById('addon-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('addon-name').value.trim();
    const price = Number(document.getElementById('addon-price').value);
    if (name !== '' && price >= 0) {
      appData.addons.push({ id: makeId(), name: name, price: price });
      logAction('settings', 'Add-on added', name + ' ' + money(price));
      saveData();
      document.getElementById('addon-form').reset();
      renderExtrasSettings();
    }
  });
  document.getElementById('modifier-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('modifier-name').value.trim();
    if (name !== '') {
      appData.modifiers.push({ id: makeId(), name: name });
      logAction('settings', 'Modifier added', name);
      saveData();
      document.getElementById('modifier-form').reset();
      renderExtrasSettings();
    }
  });

  document.getElementById('category-form').addEventListener('submit', function (event) {
    event.preventDefault();
    const name = document.getElementById('category-name').value.trim();
    if (name !== '') {
      appData.categories.push({ id: makeId(), name: name });
      logAction('settings', 'Category added', name);
      saveData();
      document.getElementById('category-form').reset();
      renderMenuSettings();
    }
  });

  document.getElementById('item-form').addEventListener('submit', async function (event) {
    event.preventDefault();
    const name = document.getElementById('item-name').value.trim();
    const price = Number(document.getElementById('item-price').value);
    if (name !== '' && price >= 0) {
      const item = {
        id: makeId(), name: name, price: price,
        categoryId: document.getElementById('item-category').value, available: true
      };
      appData.items.push(item);
      const file = document.getElementById('item-image').files[0];
      if (file) {
        try {
          itemImages[item.id] = await fileToThumbnail(file);
          saveImages();
        } catch (error) {
          showToast('Could not read that photo');
        }
      }
      logAction('settings', 'Menu item added', name + ' ' + money(price));
      saveData();
      document.getElementById('item-name').value = '';
      document.getElementById('item-price').value = '';
      document.getElementById('item-image').value = '';
      renderMenuSettings();
    }
  });
}


/* =====================================================
   HII NI USALAMA (LOGI, KUREJESHA, BACKUP, USHAHIDI NA FARAGHA)

   1. LOGI: kila tukio muhimu linaandikwa (nani, nini, lini). Kila mstari
      umefungwa kwa alama (hash) ya mstari uliotangulia, kwa hiyo mtu
      akibadilisha au kufuta mstari wa katikati, "Verify integrity"
      inagundua. Hakuna kitufe cha kufuta logi.
   2. KUREJESHA: kila kinachofutwa kinaenda Recovery (Trash). Oda
      hazifutwi kamwe. Nakala kamili ya data inahifadhiwa kila siku.
   3. USHAHIDI: "Export evidence" inatoa faili lenye logi, oda na alama
      ya kuthibitisha kwamba faili halijabadilishwa baadaye.
   4. FARAGHA: vitendo vizito vinahitaji password; jina la mteja linaweza
      kufutwa bila kugusa rekodi za pesa.

   KIKOMO CHA KUWA WAZI: data iko kwenye browser hii. Mtu mwenye ufikiaji
   wa kifaa anaweza kuchezea localStorage. Kwa ushahidi usiopingika,
   logi inapaswa kuhifadhiwa kwenye server au kutumwa nje (Export evidence
   mara kwa mara na itume kwa email au mhasibu).
   ===================================================== */

const AUDIT_KEY = 'rsphere-audit:';
const AUDIT_HEAD_KEY = 'rsphere-audithead:';
const SNAPSHOT_KEY = 'rsphere-snapshots:';
const IDLE_MINUTES = 30;              // dakika za kutotumia kabla ya kutolewa nje kiotomatiki

let logFilter = 'all';                // all | money | void | delete | security
let pendingPasswordAction = null;     // kitendo kinachosubiri password
let lastActivity = Date.now();        // mara ya mwisho mtumiaji alipogusa kifaa

// ---------- LOGI ----------

function getAudit(email) {
  try {
    return JSON.parse(localStorage.getItem(AUDIT_KEY + email)) || [];
  } catch (error) {
    return [];
  }
}

// Alama (hash) ya mstari wa logi: inajumuisha mstari uliotangulia, kwa hiyo kubadilisha chochote kunagunduliwa
function auditHash(entry) {
  const parts = [entry.prevHash, entry.seq, entry.time, entry.user, entry.category, entry.action, entry.details];
  if (entry.role) {
    parts.push(entry.role);   // mistari ya zamani haina jukumu, kwa hiyo inabaki sahihi
  }
  return sha256(parts.join('|'));
}

// Andika tukio kwenye logi (category: money | void | delete | security | order | settings | backup).
// Logi ni ya biashara nzima: owner anaona kila kilichofanywa na kila mfanyakazi, na nani alifanya.
function logAction(category, action, details, userEmail) {
  const email = userEmail || currentUser || localStorage.getItem(SESSION_KEY) || '';
  const account = getAccounts().find(function (a) { return a.email === email; });
  const business = account ? account.businessEmail : appEmail;
  if (!business) {
    return;
  }
  const entries = getAudit(business);
  const last = entries[entries.length - 1];
  const entry = {
    seq: entries.length + 1,
    time: Date.now(),
    user: email,
    role: account ? roleLabel(account) : '',
    category: category,
    action: action,
    details: details || '',
    prevHash: last ? last.hash : 'GENESIS'
  };
  entry.hash = auditHash(entry);
  entries.push(entry);
  try {
    localStorage.setItem(AUDIT_KEY + business, JSON.stringify(entries));
    localStorage.setItem(AUDIT_HEAD_KEY + business, JSON.stringify({ count: entries.length, hash: entry.hash }));
  } catch (error) {
    // hifadhi imejaa: pakua ushahidi na backup kisha uongeze nafasi
  }
}

// Kagua kama logi imechezewa: kila mstari lazima ulingane na alama yake na ule uliotangulia
function verifyAudit(email) {
  const entries = getAudit(email);
  let previous = 'GENESIS';
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expected = auditHash({ prevHash: previous, seq: entry.seq, time: entry.time, user: entry.user, role: entry.role,
                                 category: entry.category, action: entry.action, details: entry.details });
    if (entry.seq !== i + 1 || entry.prevHash !== previous || entry.hash !== expected) {
      return { ok: false, message: 'Entry #' + (i + 1) + ' was changed or entries before it were removed.' };
    }
    previous = entry.hash;
  }
  // Kuondolewa kwa mistari ya mwisho kunagunduliwa kwa kulinganisha na rekodi ya kichwa
  try {
    const head = JSON.parse(localStorage.getItem(AUDIT_HEAD_KEY + email));
    if (head && (head.count !== entries.length || head.hash !== previous)) {
      return { ok: false, message: 'The newest entries were removed (expected ' + head.count + ', found ' + entries.length + ').' };
    }
  } catch (error) {
    // hakuna rekodi ya kichwa
  }
  return { ok: true, message: entries.length + ' entries, all intact.' };
}

// ---------- VILIVYOFUTWA (RECOVERY) ----------

function moveToTrash(kind, label, data, extra) {
  appData.trash.push({
    id: makeId(), kind: kind, label: label, extra: extra || {},
    data: JSON.parse(JSON.stringify(data)),       // nakala kamili
    deletedAt: Date.now(), deletedBy: currentUser, restoredAt: 0
  });
}

function restoreFromTrash(trashId) {
  const entry = appData.trash.find(function (item) { return item.id === trashId; });
  if (!entry) {
    return;
  }
  if (entry.kind === 'zone') {
    appData.zones.push(entry.data);
  } else if (entry.kind === 'table') {
    const zone = appData.zones.find(function (item) { return item.id === entry.extra.zoneId; });
    if (!zone) {
      showToast('Restore its zone first');
      return;
    }
    entry.data.orderId = null;
    zone.tables.push(entry.data);
  } else if (entry.kind === 'item') {
    appData.items.push(entry.data);
  } else if (entry.kind === 'category') {
    appData.categories.push(entry.data);
  } else if (entry.kind === 'addon') {
    appData.addons.push(entry.data);
  } else if (entry.kind === 'modifier') {
    appData.modifiers.push(entry.data);
  } else if (entry.kind === 'charge') {
    appData.settings.extraCharges.push(entry.data);
  } else if (entry.kind === 'special') {
    appData.settings.specialDiscounts.push(entry.data);
  }
  entry.restoredAt = Date.now();                  // rekodi inabaki kama ushahidi
  logAction('backup', 'Restored from recovery', entry.label);
  saveData();
  renderSecurity();
  showToast('Restored');
}

// ---------- NAKALA ZA AKIBA (SNAPSHOTS) ----------

function getSnapshots() {
  try {
    return JSON.parse(localStorage.getItem(SNAPSHOT_KEY + appEmail)) || [];
  } catch (error) {
    return [];
  }
}

// Hifadhi nakala kamili ya data (siku 14 za mwisho zinabaki)
function saveSnapshot(reason) {
  if (!appData) {
    return;
  }
  const list = getSnapshots();
  list.push({ id: makeId(), time: Date.now(), reason: reason, data: JSON.stringify(appData) });
  while (list.length > 14) {
    list.shift();
  }
  try {
    localStorage.setItem(SNAPSHOT_KEY + appEmail, JSON.stringify(list));
  } catch (error) {
    // hifadhi imejaa
  }
}

// Weka data iliyorejeshwa: namba za oda hazirudi nyuma, na orodha ya vilivyofutwa inaunganishwa
function applyRestoredData(restored) {
  const nextNumber = Math.max(appData.settings.nextNumber, (restored.settings && restored.settings.nextNumber) || 0);
  const keepTrash = appData.trash;

  appData = Object.assign(defaultData(), restored);
  appData.settings = Object.assign(defaultData().settings, restored.settings);
  appData.settings.nextNumber = nextNumber;

  const ids = {};
  appData.trash = keepTrash.concat(restored.trash || []).filter(function (entry) {
    if (ids[entry.id]) {
      return false;
    }
    ids[entry.id] = true;
    return true;
  });
  currentOrderId = null;
}

function restoreSnapshot(snapshotId) {
  const snapshot = getSnapshots().find(function (item) { return item.id === snapshotId; });
  if (!snapshot) {
    return;
  }
  askPassword('Restoring replaces the current tables, menu and orders with the copy from ' + formatTime(snapshot.time) +
              '. The current data is saved first.', function () {
    saveSnapshot('Before restore');
    applyRestoredData(JSON.parse(snapshot.data));
    logAction('backup', 'Copy restored', formatTime(snapshot.time) + ' (' + snapshot.reason + ')');
    saveData();
    renderSecurity();
    showToast('Data restored');
  });
}

// "Start fresh": data inafutwa lakini nakala inabaki; mipangilio na namba za oda zinaendelea
function startFresh() {
  askPassword('This clears all tables, menu and orders. A copy is saved first, so you can restore it later.', function () {
    saveSnapshot('Before start fresh');
    const fresh = defaultData();
    fresh.settings = appData.settings;
    fresh.trash = appData.trash;
    appData = fresh;
    currentOrderId = null;
    logAction('delete', 'Data cleared (start fresh)');
    saveData();
    renderSecurity();
    showToast('Fresh start. A copy was saved in Recovery.');
  });
}

// ---------- BACKUP, USHAHIDI NA FARAGHA ----------

function downloadBackup() {
  askPassword('A backup contains all your sales data and customer details.', function () {
    const payload = { app: 'R-Sphere-backup', version: 1, exportedAt: new Date().toISOString(), email: appEmail, data: appData, images: itemImages };
    downloadFile('r-sphere-backup-' + dateStamp() + '.json', JSON.stringify(payload, null, 2));
    logAction('backup', 'Backup downloaded');
    showToast('Backup downloaded');
  });
}

// Rejesha kutoka kwenye faili la backup
function restoreBackupFile(file) {
  const reader = new FileReader();
  reader.onload = function () {
    let payload = null;
    try {
      payload = JSON.parse(reader.result);
    } catch (error) {
      payload = null;
    }
    if (!payload || payload.app !== 'R-Sphere-backup' || !payload.data || !payload.data.settings) {
      showToast('This is not an R-Sphere backup file');
      return;
    }
    askPassword('Restoring replaces the current data with the backup from ' + (payload.exportedAt || 'unknown date') +
                '. The current data is saved first.', function () {
      saveSnapshot('Before backup restore');
      applyRestoredData(payload.data);
      if (payload.images) {
        itemImages = payload.images;   // picha zinarudishwa pamoja na backup
        saveImages();
      }
      logAction('backup', 'Backup restored', payload.exportedAt || '');
      saveData();
      renderSecurity();
      showToast('Backup restored');
    });
  };
  reader.readAsText(file);
}

// Faili la ushahidi: logi kamili + oda + vilivyofutwa + alama ya kuthibitisha (fingerprint)
function exportEvidence() {
  askPassword('The evidence package contains the full activity log and every order.', function () {
    const audit = getAudit(appEmail);
    const check = verifyAudit(appEmail);
    const evidence = {
      product: 'R-Sphere',
      exportedAt: new Date().toISOString(),
      exportedBy: currentUser,
      business: appData.settings.businessName,
      logIntact: check.ok,
      logCheck: check.message,
      logEntries: audit.length,
      activityLog: audit,
      orders: appData.orders,
      deletedItems: appData.trash,
      settings: appData.settings
    };
    // Alama ya kidole: SHA-256 ya "package". Ukiihifadhi mahali pengine (email, mhasibu),
    // faili likibadilishwa baadaye alama haitalingana.
    const fingerprint = sha256(JSON.stringify(evidence));
    downloadFile('r-sphere-evidence-' + dateStamp() + '.json', JSON.stringify({ fingerprint: fingerprint, package: evidence }, null, 2));
    logAction('backup', 'Evidence exported', 'fingerprint ' + fingerprint.slice(0, 16));
    window.prompt('Evidence saved. Copy this fingerprint and keep it safe (email it to yourself or your accountant):', fingerprint);
  });
}

// Haki ya faragha: pakua kila kitu kuhusu akaunti
function exportMyData() {
  askPassword('This file contains everything stored about your account.', function () {
    const account = getCurrentAccount();
    const payload = { exportedAt: new Date().toISOString(),
                      account: { companyName: account.companyName, email: account.email, createdAt: account.createdAt },
                      data: appData };
    downloadFile('r-sphere-my-data-' + dateStamp() + '.json', JSON.stringify(payload, null, 2));
    logAction('backup', 'Personal data exported');
    showToast('Your data was downloaded');
  });
}

// Haki ya kufutiwa: majina ya wateja yanafutwa, lakini rekodi za pesa zinabaki (zinahitajika kisheria kwa kodi)
function eraseCustomerNames() {
  askPassword('Customer names and phone numbers will be replaced with "(erased)" on every order. Sales and money records stay.', function () {
    let count = 0;
    appData.orders.forEach(function (order) {
      if (order.customer && order.customer !== '(erased)') {
        order.customer = '(erased)';
        count++;
      }
    });
    logAction('delete', 'Customer names erased', count + ' orders');
    saveData();
    showToast(count + ' customer names erased');
  });
}

// ---------- PASSWORD KWA VITENDO VIZITO ----------

function askPassword(note, callback) {
  pendingPasswordAction = callback;
  document.getElementById('password-form').reset();
  document.getElementById('password-note').textContent = note;
  showMessage('password-message', '');
  openModal('password-modal');
  document.getElementById('password-confirm').focus();
}

// ---------- UKURASA WA SECURITY ----------

function renderSecurity() {
  renderLog();
  renderRecovery();
  refreshSettingsSummaries();
}

function renderLog() {
  const box = document.getElementById('log-list');
  box.innerHTML = '';

  const entries = getAudit(appEmail)
    .filter(function (entry) { return logFilter === 'all' || entry.category === logFilter; })
    .reverse()                       // mpya juu
    .slice(0, 200);

  if (entries.length === 0) {
    box.appendChild(makeElement('p', 'records-empty', 'Nothing here yet.'));
    return;
  }

  // Kila tukio ni safu moja: aina + kitendo, maelezo, na namba/muda/mtumiaji
  entries.forEach(function (entry) {
    const item = makeElement('div', 'log-item');
    const top = makeElement('div', 'log-top');
    top.appendChild(makeElement('span', 'log-tag tag-' + entry.category, entry.category));
    top.appendChild(makeElement('strong', '', entry.action));
    item.appendChild(top);
    if (entry.details) {
      item.appendChild(makeElement('p', 'log-details', entry.details));
    }
    item.appendChild(makeElement('small', 'log-time', '#' + entry.seq + ' \u00b7 ' + formatTime(entry.time) + ' \u00b7 ' + entry.user + (entry.role ? ' (' + entry.role + ')' : '')));
    box.appendChild(item);
  });
}

function renderRecovery() {
  // Vilivyofutwa ambavyo bado havijarejeshwa
  const trashBox = document.getElementById('trash-list');
  trashBox.innerHTML = '';
  const trash = appData.trash.filter(function (entry) { return !entry.restoredAt; }).reverse();
  if (trash.length === 0) {
    trashBox.appendChild(makeElement('p', 'list-empty', 'Nothing deleted.'));
  }
  trash.forEach(function (entry) {
    const row = makeElement('div', 'list-row');
    const info = makeElement('span', 'grow', entry.label);
    info.appendChild(makeElement('small', '', '  ' + formatTime(entry.deletedAt) + ' \u00b7 ' + entry.deletedBy));
    row.appendChild(info);
    const button = makeElement('button', 'mini-button', 'Restore');
    button.type = 'button';
    button.addEventListener('click', function () { restoreFromTrash(entry.id); });
    row.appendChild(button);
    trashBox.appendChild(row);
  });

  // Nakala za akiba
  const snapshotBox = document.getElementById('snapshot-list');
  snapshotBox.innerHTML = '';
  const snapshots = getSnapshots().reverse();
  if (snapshots.length === 0) {
    snapshotBox.appendChild(makeElement('p', 'list-empty', 'The first copy is saved with your first change.'));
  }
  snapshots.forEach(function (snapshot) {
    const row = makeElement('div', 'list-row');
    const info = makeElement('span', 'grow', formatTime(snapshot.time));
    info.appendChild(makeElement('small', '', '  ' + snapshot.reason));
    row.appendChild(info);
    const button = makeElement('button', 'mini-button', 'Restore');
    button.type = 'button';
    button.addEventListener('click', function () { restoreSnapshot(snapshot.id); });
    row.appendChild(button);
    snapshotBox.appendChild(row);
  });
}

function setupSecurity() {
  // Filters za logi
  const chips = document.querySelectorAll('[data-log-filter]');
  chips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      logFilter = chip.dataset.logFilter;
      chips.forEach(function (other) {
        other.classList.toggle('chip-active', other === chip);
      });
      renderLog();
    });
  });

  document.getElementById('verify-log').addEventListener('click', function () {
    const check = verifyAudit(appEmail);
    logAction('security', 'Log verified', check.ok ? 'intact' : 'PROBLEM: ' + check.message);
    showToast(check.ok ? 'Log is intact: ' + check.message : 'WARNING: ' + check.message);
    renderLog();
  });
  document.getElementById('export-evidence').addEventListener('click', exportEvidence);

  document.getElementById('reset-data').addEventListener('click', startFresh);
  document.getElementById('download-backup').addEventListener('click', downloadBackup);
  document.getElementById('restore-backup').addEventListener('click', function () {
    document.getElementById('backup-file').click();
  });
  document.getElementById('backup-file').addEventListener('change', function (event) {
    if (event.target.files[0]) {
      restoreBackupFile(event.target.files[0]);
    }
    event.target.value = '';           // ruhusu kuchagua faili lilelile tena
  });

  document.getElementById('export-my-data').addEventListener('click', exportMyData);
  document.getElementById('erase-customers').addEventListener('click', eraseCustomerNames);

  // Taarifa ya faragha (kutoka Security na kutoka Signup)
  const openPrivacy = function (event) {
    event.preventDefault();
    openModal('privacy-modal');
  };
  document.getElementById('read-privacy').addEventListener('click', openPrivacy);
  document.getElementById('open-privacy').addEventListener('click', openPrivacy);
  document.getElementById('privacy-close').addEventListener('click', function () { closeModal('privacy-modal'); });

  // Dirisha la password
  document.getElementById('password-cancel').addEventListener('click', function () {
    pendingPasswordAction = null;
    closeModal('password-modal');
  });
  document.getElementById('password-form').addEventListener('submit', async function (event) {
    event.preventDefault();
    const ok = await verifyPassword(currentUser, document.getElementById('password-confirm').value);
    if (!ok) {
      logAction('security', 'Password check failed');
      showMessage('password-message', 'Wrong password.');
      return;
    }
    closeModal('password-modal');
    const action = pendingPasswordAction;
    pendingPasswordAction = null;
    if (action) {
      action();
    }
  });
}

// ---------- KUTOLEWA NJE KIOTOMATIKI (FARAGHA KWENYE KIFAA CHA PAMOJA) ----------

function setupIdleLogout() {
  ['pointerdown', 'keydown', 'scroll'].forEach(function (eventName) {
    window.addEventListener(eventName, function () { lastActivity = Date.now(); }, { passive: true });
  });
  setInterval(function () {
    if (getCurrentAccount() && Date.now() - lastActivity > IDLE_MINUTES * 60000) {
      logAction('security', 'Auto logout', 'inactive for ' + IDLE_MINUTES + ' minutes');
      logout();
      showToast('Logged out after ' + IDLE_MINUTES + ' minutes of inactivity');
    }
  }, 30000);
}


/* =====================================================
   HII NI KUANZISHA (WASHA KILA KITU)
   ===================================================== */

drawScene();
initScene();
setupLogin();
setupSignup();
setupTables();
setupTicket();
setupRecords();
setupReport();
setupSettings();
setupCustomize();
setupUserMenu();
setupLockedModules();
setupSecurity();
setupIdleLogout();

document.getElementById('logout-button').addEventListener('click', logout);

// Esc inafunga madirisha na drawer
document.addEventListener('keydown', function (event) {
  if (event.key === 'Escape') {
    closeUserMenu();
    document.querySelectorAll('.modal-backdrop').forEach(function (modal) {
      modal.classList.remove('modal-open');
    });
    if (document.body.dataset.view === 'tables') {
      closeDrawer();
    }
  }
});

// Sasisha dakika, pete za muda na jikoni kila sekunde 30 (ukiwa kwenye ukurasa husika)
setInterval(function () {
  const view = document.body.dataset.view;
  if (!appData) {
    return;
  }
  if (view === 'tables') {
    renderTables();
    if (selectedTableId) {
      refreshDrawer();
    }
  } else if (view === 'kitchen') {
    renderKitchen();
  } else if (view === 'dashboard') {
    updateClock();
  }
}, 30000);

// Saa ya dashboard inasasishwa kila sekunde
setInterval(function () {
  if (document.body.dataset.view === 'dashboard') {
    updateClock();
  }
}, 1000);

window.addEventListener('hashchange', route);   // anwani ikibadilika, badilisha ukurasa
route();                                        // onyesha ukurasa sahihi ukifunguka
