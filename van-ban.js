/* =====================================================================
   VĂN BẢN ĐẾN, ĐI + QUÉT + NẠP FILE – phần xây thêm cho Sổ hồ sơ A5
   Cập nhật : 26/12/2026, ghép vào bản 2.14 (thêm sao lưu hằng ngày, chế độ tối, lệnh nhanh)
   Cách gắn : thêm MỘT dòng trước </body> của may-tinh.html và dien-thoai.html:
                <script src="van-ban.js"></script>
              Bỏ dòng đó đi là Sổ hồ sơ trở về đúng như cũ.
   Dữ liệu  : KHÔNG ghi vào du-lieu-ho-so.json hay cai-dat.json.
              Máy tính : van-ban-den-di.json, khoa-ghep-iphone.json và thư mục VanBanDenDi trong thư mục dữ liệu.
              iPhone   : kho riêng "so-ho-so-van-ban" trong trình duyệt.
   Dùng lại của Sổ hồ sơ (chỉ gọi, không sửa): dir, getDir, writeFile, getOcr, buildXlsx, download, khung xem PDF.
   Dễ phải sửa: TINH_TRANG, SAP_HAN_NGAY (phần B); tên mục đọc trên văn bản: TYPES, LABELS (phần A).
   An toàn  : file gửi qua lại (.enc) được mã hoá hai đầu. Dữ liệu trong thư mục và trong iPhone thì KHÔNG mã hoá, giống Sổ hồ sơ.
   ===================================================================== */
(() => {
'use strict';
const PC = !!document.getElementById('pg-so'), PHONE = !!document.getElementById('pendBar');
if ((!PC && !PHONE) || window.__a5v) return;
window.__a5v = true;

/* ===================== PHẦN A. LÕI (mã hoá, mã QR, PDF, đọc văn bản, xử lý ảnh) ===================== */
/* GÓI .enc: mã hoá hai đầu giữa iPhone và máy tính.
   Cấu trúc: 8 byte nhận dạng | 65 byte khoá công khai tạm | 12 byte IV | nội dung AES-256-GCM
   Nội dung: 4 byte độ dài | thông tin (JSON) | các trang ảnh nối tiếp nhau */
const KhoGui = (() => {
  'use strict';
  const S = globalThis.crypto.subtle, EC = { name: 'ECDH', namedCurve: 'P-256' };
  const enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true });
  const MAGIC = enc.encode('KGIAY1\r\n'), HEAD = 8 + 65;
  const fail = (code, msg) => Object.assign(new Error(msg), { code });
  const random = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
  function join(...a) {
    const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0;
    for (const x of a) { out.set(x, i); i += x.length; }
    return out;
  }
  const b64u = b => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const importPub = raw => S.importKey('raw', raw, EC, false, []);

  async function newKeys() {
    const k = await S.generateKey(EC, true, ['deriveBits']);
    return { pub: b64u(new Uint8Array(await S.exportKey('raw', k.publicKey))), priv: await S.exportKey('jwk', k.privateKey) };
  }
  async function validPub(pub) {
    try { if (!/^[\w-]{87}$/.test(pub)) return false; await importPub(unb64u(pub)); return true; } catch { return false; }
  }
  // 16 chữ số để người dùng so bằng mắt trên hai màn hình
  async function fingerprint(pub) {
    const h = new DataView(await S.digest('SHA-256', unb64u(pub)));
    return (h.getBigUint64(0) % 10n ** 16n).toString().padStart(16, '0').match(/.{4}/g).join(' ');
  }
  async function fileKey(privateKey, publicKey, ephRaw, pubRaw, use) {
    const bits = await S.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
    const h = await S.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: join(ephRaw, pubRaw), info: enc.encode('kho-giay:file:1') },
      h, { name: 'AES-GCM', length: 256 }, false, [use]);
  }
  // Chỉ cần khoá công khai: iPhone mã hoá được nhưng tự nó không mở lại được.
  async function pack(pub, meta, parts) {
    const pubRaw = unb64u(pub), eph = await S.generateKey(EC, false, ['deriveBits']);
    const ephRaw = new Uint8Array(await S.exportKey('raw', eph.publicKey)), iv = random(12), head = join(MAGIC, ephRaw);
    const key = await fileKey(eph.privateKey, await importPub(pubRaw), ephRaw, pubRaw, 'encrypt');
    const id = [...random(16)].map(x => x.toString(16).padStart(2, '0')).join('').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
    const info = enc.encode(JSON.stringify({ ...meta, v: 1, id, sizes: parts.map(p => p.length) }));
    const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, info.length);
    const data = await S.encrypt({ name: 'AES-GCM', iv, additionalData: head }, key, join(len, info, ...parts));
    return join(head, iv, new Uint8Array(data));
  }
  function readPayload(b) {
    try {
      const n = new DataView(b.buffer, b.byteOffset, 4).getUint32(0), meta = JSON.parse(dec.decode(b.subarray(4, 4 + n)));
      let i = 4 + n; const parts = meta.sizes.map(s => { const p = b.subarray(i, i + s); if (!(s > 0) || p.length !== s) throw 0; i += s; return p; });
      if (i !== b.length || !/^[0-9a-f-]{36}$/.test(meta.id)) throw 0;
      return { meta, parts };
    } catch { throw fail('BAD_CONTENT', 'Nội dung file không đúng cấu trúc.'); }
  }
  async function unpack(keys, bytes) {
    if (bytes.length < HEAD + 12 + 16 || MAGIC.some((x, i) => bytes[i] !== x)) throw fail('NOT_ENC', 'Đây không phải file .enc của app, hoặc file chưa tải về hết.');
    try {
      const ephRaw = bytes.slice(8, HEAD), priv = await S.importKey('jwk', keys.priv, EC, false, ['deriveBits']);
      const key = await fileKey(priv, await importPub(ephRaw), ephRaw, unb64u(keys.pub), 'decrypt');
      bytes = new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: bytes.slice(HEAD, HEAD + 12), additionalData: bytes.slice(0, HEAD) }, key, bytes.subarray(HEAD + 12)));
    } catch { throw fail('WRONG_KEY', 'Không giải mã được: file bị hỏng, hoặc iPhone đang ghép với một kho khác.'); }
    return readPayload(bytes);
  }
  return { newKeys, validPub, fingerprint, pack, unpack, readPayload, join };
})();

/* Vẽ mã QR (chế độ byte, mức sửa lỗi M, phiên bản 1–10) và xuất PDF. Tự viết để không cần thư viện ngoài. */
const KhoQR = (() => {
  'use strict';
  const TOTAL = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346], ECC = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26], BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
  const ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  const mul = (x, y) => { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; } return z; };
  function divisor(n) {
    const r = Array(n).fill(0); r[n - 1] = 1; let root = 1;
    for (let i = 0; i < n; i++) { for (let j = 0; j < n; j++) { r[j] = mul(r[j], root); if (j + 1 < n) r[j] ^= r[j + 1]; } root = mul(root, 2); }
    return r;
  }
  function remainder(data, div) {
    const r = div.map(() => 0);
    for (const b of data) { const f = b ^ r.shift(); r.push(0); div.forEach((c, i) => r[i] ^= mul(c, f)); }
    return r;
  }
  function codewords(bytes, v) {
    const cap = TOTAL[v - 1] - ECC[v - 1] * BLOCKS[v - 1], bits = [], put = (x, n) => { for (let i = n - 1; i >= 0; i--) bits.push((x >>> i) & 1); };
    put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(b => put(b, 8));
    put(0, Math.min(4, cap * 8 - bits.length)); while (bits.length % 8) bits.push(0);
    const data = []; for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
    for (let p = 0xEC; data.length < cap; p ^= 0xEC ^ 0x11) data.push(p);
    const nb = BLOCKS[v - 1], short = Math.floor(cap / nb), nShort = nb - cap % nb, div = divisor(ECC[v - 1]), D = [], E = [];
    for (let b = 0, i = 0; b < nb; b++) { const d = data.slice(i, i += short + (b >= nShort)); D.push(d); E.push(remainder(d, div)); }
    const out = [];
    for (let i = 0; i <= short; i++) D.forEach(d => i < d.length && out.push(d[i]));
    for (let i = 0; i < ECC[v - 1]; i++) E.forEach(e => out.push(e[i]));
    return out;
  }
  const MASKS = [(x, y) => (x + y) % 2, (x, y) => y % 2, x => x % 3, (x, y) => (x + y) % 3, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2,
    (x, y) => x * y % 2 + x * y % 3, (x, y) => (x * y % 2 + x * y % 3) % 2, (x, y) => ((x + y) % 2 + x * y % 3) % 2];
  function matrix(text) {
    const bytes = [...new TextEncoder().encode(text)];
    const v = 1 + TOTAL.findIndex((t, i) => (t - ECC[i] * BLOCKS[i]) * 8 >= 4 + (i < 9 ? 8 : 16) + bytes.length * 8);
    if (!v) throw new Error('Nội dung quá dài cho mã QR');
    const n = 17 + 4 * v, M = Array.from({ length: n }, () => Array(n).fill(false)), F = M.map(r => r.slice());
    const set = (x, y, d) => { M[y][x] = !!d; F[y][x] = true; };
    for (let i = 0; i < n; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]]) for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy; if (x >= 0 && x < n && y >= 0 && y < n) set(x, y, d !== 2 && d !== 4);
    }
    const A = ALIGN[v - 1];
    A.forEach((x, i) => A.forEach((y, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === A.length - 1) || (i === A.length - 1 && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
    if (v >= 7) { let r = v; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25); const b = v << 12 | r;
      for (let i = 0; i < 18; i++) { const x = n - 11 + i % 3, y = Math.floor(i / 3); set(x, y, b >>> i & 1); set(y, x, b >>> i & 1); } }
    const format = m => { let r = m; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537); const b = (m << 10 | r) ^ 0x5412, g = i => b >>> i & 1; // mức M = 00
      for (let i = 0; i <= 5; i++) set(8, i, g(i)); set(8, 7, g(6)); set(8, 8, g(7)); set(7, 8, g(8)); for (let i = 9; i < 15; i++) set(14 - i, 8, g(i));
      for (let i = 0; i < 8; i++) set(n - 1 - i, 8, g(i)); for (let i = 8; i < 15; i++) set(8, n - 15 + i, g(i)); set(8, n - 8, 1); };
    format(0);
    const cw = codewords(bytes, v); let i = 0;
    for (let right = n - 1; right >= 1; right -= 2) { if (right === 6) right = 5;
      for (let k = 0; k < n; k++) for (let j = 0; j < 2; j++) { const x = right - j, y = ((right + 1) & 2) === 0 ? n - 1 - k : k;
        if (!F[y][x] && i < cw.length * 8) { M[y][x] = !!(cw[i >>> 3] >>> (7 - (i & 7)) & 1); i++; } } }
    const flip = m => { for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!F[y][x] && MASKS[m](x, y) === 0) M[y][x] = !M[y][x]; };
    let best = 0, low = Infinity;
    for (let m = 0; m < 8; m++) { flip(m); format(m); const p = penalty(M, n); if (p < low) { low = p; best = m; } flip(m); }
    flip(best); format(best);
    return M;
  }
  function penalty(M, n) {
    let p = 0, dark = 0;
    for (let y = 0; y < n; y++) for (let t = 0; t < 2; t++) { let run = 0, last = null;
      for (let x = 0; x < n; x++) { const c = t ? M[x][y] : M[y][x]; if (c === last) { run++; if (run === 5) p += 3; else if (run > 5) p++; } else { run = 1; last = c; } if (!t && c) dark++; } }
    for (let y = 0; y < n - 1; y++) for (let x = 0; x < n - 1; x++) if (M[y][x] === M[y][x + 1] && M[y][x] === M[y + 1][x] && M[y][x] === M[y + 1][x + 1]) p += 3;
    // Tránh đoạn trông giống ô định vị ở góc, dễ làm máy quét nhầm
    for (let y = 0; y < n; y++) for (const l of [M[y], M.map(q => q[y])]) { const t = l.map(Number).join(''); for (const k of ['10111010000', '00001011101']) for (let i = -1; (i = t.indexOf(k, i + 1)) >= 0;) p += 40; }
    return p + Math.floor(Math.abs(dark / n / n - .5) * 20) * 10;
  }
  const svg = text => { const M = matrix(text), n = M.length; let d = '';
    M.forEach((r, y) => r.forEach((c, x) => { if (c) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
    return `<svg viewBox="0 0 ${n + 8} ${n + 8}" role="img" aria-label="Mã QR ghép iPhone" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="${d}" fill="#000"/></svg>`; };
  return { matrix, svg };
})();

// Ghép các ảnh JPEG thành PDF khổ A4, trang ngang/dọc theo ảnh.
function makePdf(pages) { // pages: [{w, h, bytes}]
  const enc = new TextEncoder(), out = [], at = []; let pos = 0;
  const add = b => { b = typeof b === 'string' ? enc.encode(b) : b; out.push(b); pos += b.length; };
  const obj = (n, ...body) => { at[n] = pos; add(`${n} 0 obj\n`); body.forEach(add); add('\nendobj\n'); };
  const ref = i => 3 + i * 3;
  add('%PDF-1.4\n%'); add(new Uint8Array([226, 227, 207, 211, 10]));
  obj(1, '<</Type/Catalog/Pages 2 0 R>>');
  obj(2, `<</Type/Pages/Count ${pages.length}/Kids[${pages.map((_, i) => ref(i) + ' 0 R').join(' ')}]>>`);
  pages.forEach((p, i) => {
    const [W, H] = p.w > p.h ? [841.89, 595.28] : [595.28, 841.89], k = Math.min(W / p.w, H / p.h), w = p.w * k, h = p.h * k, n = ref(i);
    const draw = `q ${w.toFixed(2)} 0 0 ${h.toFixed(2)} ${((W - w) / 2).toFixed(2)} ${((H - h) / 2).toFixed(2)} cm /I Do Q`;
    obj(n, `<</Type/Page/Parent 2 0 R/MediaBox[0 0 ${W} ${H}]/Resources<</XObject<</I ${n + 2} 0 R>>>>/Contents ${n + 1} 0 R>>`);
    obj(n + 1, `<</Length ${draw.length}>>stream\n${draw}\nendstream`);
    obj(n + 2, `<</Type/XObject/Subtype/Image/Width ${p.w}/Height ${p.h}/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length ${p.bytes.length}>>stream\n`, p.bytes, '\nendstream');
  });
  const x = pos; add(`xref\n0 ${at.length}\n0000000000 65535 f \n${at.slice(1).map(o => String(o).padStart(10, '0') + ' 00000 n \n').join('')}trailer<</Size ${at.length}/Root 1 0 R>>\nstartxref\n${x}\n%%EOF`);
  return new Blob(out, { type: 'application/pdf' });
}

/* ĐỌC GIẤY TỜ: tách thông tin từ chữ bằng quy tắc, chạy ngay trên máy, không dùng AI.
   Muốn đọc thêm mục mới: thêm một dòng vào LABELS. Mẫu viết KHÔNG DẤU, chữ thường; mục cụ thể đặt trước mục chung. */
const KhoDoc = (() => {
  'use strict';
  const NAME = '(?:ho,? (?:chu dem,? )?(?:va )?ten(?: khai sinh)?|ho ten)', ID = 'so (?:dinh danh(?: ca nhan)?(?: ?/ ?cmnd)?|cccd|cmnd|can cuoc(?: cong dan)?|the can cuoc)';
  const LABELS = [
    ['Họ và tên chủ hộ', NAME + ' (?:cua )?chu ho', 'text'], ['Quan hệ với chủ hộ', '(?:moi )?quan he voi chu ho', 'text'],
    ['Số định danh của chủ hộ', ID + ' (?:cua )?chu ho', 'id'], ['Họ và tên', NAME, 'text'],
    ['Ngày sinh', '(?:ngay,? ?thang,? ?nam sinh|ngay sinh|sinh ngay)', 'date'], ['Giới tính', 'gioi tinh', 'text'],
    ['Số định danh cá nhân', ID, 'id'], ['Số điện thoại', '(?:so )?(?:dien thoai|sdt)(?: lien he)?', 'phone'], ['Email', 'e-?mail', 'text'],
    ['Nơi thường trú', '(?:noi thuong tru|dia chi thuong tru|ho khau thuong tru)', 'long'], ['Nơi tạm trú', '(?:noi tam tru|dia chi tam tru)', 'long'],
    ['Nơi ở hiện tại', '(?:noi o hien (?:tai|nay)|cho o hien (?:tai|nay))', 'long'], ['Nội dung đề nghị', 'noi dung de nghi', 'long'],
    ['Quốc tịch', 'quoc tich', 'text'], ['Dân tộc', 'dan toc', 'text'], ['Quê quán', 'que quan', 'long'],
    ['Thời hạn', '(?:thoi han(?: tam tru)?|co gia tri den)', 'text'],
  ].map(([label, re, kind]) => ({ label, kind, re: new RegExp(`(?:^|[\\s.)])(${re})(?=[\\s:.(]|$)`, 'g') }));
  // Bỏ dấu nhưng giữ nguyên độ dài, để vị trí tìm được trên chữ không dấu dùng được cho chữ gốc.
  const fold = s => Array.from({ length: s.length }, (_, i) => { const c = s[i].toLowerCase(); return c === 'đ' ? 'd' : (c.normalize('NFD')[0] || s[i]); }).join('');
  const clean = s => s.replace(/\s+/g, ' ').replace(/^[\s:.;,\-–…_]+|[\s;,…_]+$/g, '').trim();
  function date(v) {
    const m = fold(v).match(/(\d{1,2})\s*(?:[\/\-.]|thang|\s)\s*(\d{1,2})\s*(?:[\/\-.]|nam|\s)\s*(\d{4})/); if (!m) return null;
    const [d, mo, y] = m.slice(1).map(Number), t = new Date(Date.UTC(y, mo - 1, d)), p = n => String(n).padStart(2, '0');
    return { value: `${p(d)}/${p(mo)}/${y}`, sure: t.getUTCMonth() === mo - 1 && t.getUTCDate() === d && y > 1900 && t <= new Date() };
  }
  function shape(kind, raw) {
    const v = clean(raw), digits = v.replace(/[\s.]/g, '');
    if (kind === 'id') { const m = digits.match(/\d{6,}/); return m ? { value: m[0], sure: m[0].length === 12 } : { value: v, sure: false }; }
    if (kind === 'phone') { const m = digits.match(/(?:\+84|0)\d{9}(?!\d)/); return m ? { value: m[0], sure: true } : { value: v, sure: false }; }
    if (kind === 'date') return date(v) || { value: v, sure: false };
    return { value: v, sure: v.length < 200 };
  }
  // ---- Văn bản hành chính: dựa vào vị trí các thành phần thể thức (Nghị định 30/2020/NĐ-CP về công tác văn thư) ----
  const TYPES = ['Nghị quyết', 'Nghị định', 'Quyết định', 'Thông tư liên tịch', 'Thông tư', 'Pháp lệnh', 'Luật', 'Lệnh', 'Chỉ thị', 'Quy chế', 'Quy định', 'Thông cáo', 'Thông báo', 'Hướng dẫn', 'Chương trình', 'Kế hoạch',
    'Phương án', 'Đề án', 'Dự án', 'Báo cáo', 'Biên bản', 'Tờ trình', 'Hợp đồng', 'Công văn', 'Công điện', 'Bản ghi nhớ', 'Bản thỏa thuận', 'Giấy ủy quyền', 'Giấy mời', 'Giấy giới thiệu', 'Phiếu gửi', 'Phiếu chuyển', 'Phiếu báo', 'Kết luận'];
  const upper = t => /\p{L}/u.test(t) && t === t.toLocaleUpperCase('vi'), NUMBER = /^(?:luat |phap lenh )?so\s*:?\s*([\d\s.…_]*\/\s*[^\s,;]+)/;
  const PLACE = /^(.{2,60}?),\s*ngay\s*([\d\s.…_]{1,12})\s*thang\s*([\d\s.…_]{1,12})\s*nam\s*(\d{4})/, MOTTO = /^(cong hoa xa hoi chu nghia viet nam|doc lap\W+tu do\W+hanh phuc|dang cong san viet nam)/;
  const TITLE = /^(tm|kt|tl|tuq|q)\s*\.|^(quyen |pho )?(chu tich|giam doc|cuc truong|vu truong|truong|pho|thu truong|bo truong|thu tuong|chanh|vien truong|tong|hieu truong|bi thu|nguoi )/;
  function official(text) {
    // Hai cột đầu văn bản khi dán vào thường nằm chung một dòng, cách nhau bằng tab hoặc nhiều dấu cách
    const L = text.replace(/[ \u00a0]+$/gm, '').split('\n').flatMap(l => { const c = l.split(/\t+| {3,}(?=(?:C[ỘO]NG H|Đ[ộo]c l|[^\n,]{2,60}, *ngày))/).map(x => x.replace(/[\u00a0\s]+/g, ' ').trim()); return c.length > 1 ? c.filter(Boolean) : c; });
    const F = L.map(fold), n = L.length, dash = i => /^[\s\-–—_*.=o]*$/.test(F[i]) , fields = [];
    const put = (label, value, sure = true) => { value = clean(value || '').replace(/[.;]+$/, ''); if (value) fields.push({ label, value, sure }); };
    const at = (re, from = 0, to = n) => { for (let i = from; i < to; i++) if (re.test(F[i])) return i; return -1; };
    const num = at(NUMBER, 0, Math.min(n, 40)), place = at(PLACE, 0, Math.min(n, 40)), vv = at(/^(v\/v|ve viec)\b/, 0, Math.min(n, 40));
    let type = -1, name = '', rest = '';
    for (let i = 0; i < Math.min(n, 45) && type < 0; i++) for (const t of TYPES) { const k = fold(t);
      if (F[i] === k || (F[i].startsWith(k + ' ') && upper(L[i].slice(0, t.length)) && i > num)) { type = i; name = t; rest = L[i].slice(t.length); break; } }

    // Cơ quan ban hành: các dòng đầu, trước số ký hiệu / tên loại, bỏ quốc hiệu và địa danh
    const stop = [num, type, vv, place].filter(i => i >= 0).sort((a, b) => a - b)[0] ?? 0, org = [];
    for (let i = 0; i < stop; i++) { const x = L[i].replace(/\s*C[ỘO]NG H[ÒO][AÀ] X[ÃA] H[ỘO]I.*$/i, '').trim(); if (dash(i) || !x || MOTTO.test(fold(x)) || !upper(x)) continue;
      if (org.length && /^(ve |va |quan ly |trat tu |thuoc )/.test(fold(x))) org[org.length - 1] += ' ' + x; else org.push(x); }
    if (org.length) { put('Cơ quan ban hành', org[org.length - 1], org.length <= 2); put('Cơ quan cấp trên', org.slice(0, -1).join(', '), org.length === 2); }
    if (num >= 0) { const m = F[num].match(NUMBER), a = F[num].indexOf(m[1]), v = L[num].slice(a, a + m[1].length).replace(/[\s.…_]+/g, ''); put('Số, ký hiệu', v, /^\d/.test(v)); }
    if (type >= 0 || vv >= 0) put('Loại văn bản', type >= 0 ? name : 'Công văn');

    // Trích yếu: sau "V/v", hoặc ngay dưới tên loại, đến dòng trống hay phần nội dung
    const ends = i => !L[i] || dash(i) || MOTTO.test(F[i]) || PLACE.test(F[i]) || NUMBER.test(F[i]) || /^(kinh gui|can cu|thuc hien|theo |dieu \d|phan |chuong |[ivx]+\s*[.\/)]|\d+\s*[.)]|- |noi dung:|can cu:)/.test(F[i]);
    const collect = i => { const out = []; for (; i < n && out.length < 6 && !ends(i); i++) { if (out.length && upper(L[i]) && !upper(out[0])) break; if (out.length && /^\p{Lu}/u.test(L[i]) && !upper(L[i]) && /[.;:]$/.test(L[i])) break; // câu trọn vẹn: đã sang phần nội dung
      if (out.length && upper(out[0]) && (!upper(L[i]) || TITLE.test(F[i]))) break; out.push(L[i]); } return out.join(' '); };
    let brief = '';
    if (vv >= 0 && (type < 0 || vv < type)) { const h = L[vv].replace(/^(v\/v|về việc)[\s:]*/i, ''); brief = [h, collect(vv + 1)].filter(Boolean).join(' '); brief = brief.charAt(0).toLocaleUpperCase('vi') + brief.slice(1); }
    else if (type >= 0) { let i = type + 1; while (i < n && i < type + 4 && (!L[i] || dash(i))) i++; brief = [rest, collect(i)].filter(Boolean).join(' '); }
    put('Trích yếu', brief, brief.length < 400);
    if (place >= 0) { const m = F[place].match(PLACE), d = date(`${m[2].trim()}/${m[3].trim()}/${m[4]}`); put('Ngày ban hành', d ? d.value : L[place].slice(m[1].length + 1), !!d && d.sure); put('Địa danh', L[place].slice(0, m[1].length)); }

    const list = i => { const out = []; const first = L[i].replace(/^[^:]*:?/, '').trim(); if (first) out.push(first); for (let j = i + 1; j < n && j < i + 25; j++) { if (!L[j]) { if (out.length) break; continue; } if (!/^[-–+•]/.test(L[j])) { if (out.length || j > i + 2) break; continue; } out.push(L[j]); } return out.map(x => clean(x.replace(/^[-–+•\s]+/, '')).replace(/[.;]+$/, '')).join('; '); };
    const to = at(/^kinh gui/), cc = at(/^noi nhan\s*:/); if (to >= 0) put('Kính gửi', list(to));

    // Chữ ký: chức vụ viết hoa ở cuối văn bản, tên người ký là dòng họ tên cuối cùng bên dưới. Dễ nhầm nên luôn nhắc kiểm tra.
    const body = Math.max(to, type, vv, num) + 1; let sign = -1; for (let i = n - 1; i >= body; i--) if (upper(L[i]) && TITLE.test(F[i])) { sign = i; while (sign - 1 >= body && upper(L[sign - 1]) && TITLE.test(F[sign - 1])) sign--; break; }
    if (sign >= 0) { let e = sign; const t = []; while (e < n && L[e] && upper(L[e])) t.push(L[e++]);
      let who = ''; for (; e < n; e++) { if (/^noi nhan/.test(F[e])) break; if (L[e].split(' ').length >= 2 && L[e].split(' ').length <= 8 && !/[\d:;()\/]|^[-–+•]/.test(L[e]) && L[e].split(' ').filter(w => /^\p{Lu}/u.test(w)).length >= 2) { who = L[e]; break; } }
      put('Người ký', who, false); put('Chức vụ người ký', t.join(' '), false); }
    if (cc >= 0) put('Nơi nhận', list(cc));
    const due = low1(F.join('\n')).match(/(?:truoc|cham nhat(?: la)?|han cuoi|truoc \d+ ?(?:h|gio)[^\n]{0,8})\s*(?:den )?ngay\s*(\d{1,2}\s*(?:\/|-|\.|thang)\s*\d{1,2}\s*(?:\/|-|\.|nam)\s*\d{4})/); const dd = due && date(due[1]); if (dd) put('Thời hạn nêu trong văn bản', dd.value, false);
    const v = l => fields.find(f => f.label === l)?.value;
    return { kind: 'van-ban', guess: '', fields, name: [[v('Loại văn bản'), v('Số, ký hiệu')].filter(Boolean).join(' '), v('Trích yếu')].filter(Boolean).join(' – ').slice(0, 200), strong: num >= 0 || (vv >= 0 && place >= 0) };
  }
  const low1 = s => s.replace(/ +/g, ' ');

  // mode: '' tự nhận | 'van-ban' | 'ca-nhan'
  function parse(input, mode = '') {
    const raw = String(input).normalize('NFC').replace(/\r\n?/g, '\n');
    if (mode !== 'ca-nhan') { const o = official(raw); if (mode === 'van-ban' || o.strong) return o; }
    return { kind: 'ca-nhan', ...personal(raw) };
  }
  function personal(input) {
    const text = input.replace(/[\u00a0\t]/g, ' '), low = fold(text), hits = [];
    for (const L of LABELS) for (const m of low.matchAll(L.re)) {
      const at = m.index + m[0].length - m[1].length, end = m.index + m[0].length;
      if (!hits.some(h => at < h.end && end > h.at)) hits.push({ at, end, L });
    }
    // Chỉ nhận khi sau tên mục có dấu hai chấm, hoặc là "sinh ngày ..."
    const real = hits.filter(h => /^\s*(?:\([^)\n]*\)\s*)?:/.test(text.slice(h.end)) || (h.L.kind === 'date' && /^\s*\d/.test(text.slice(h.end)))).sort((a, b) => a.at - b.at);
    const fields = [], used = [];
    const push = f => { if (f.value && !fields.some(x => x.label === f.label && x.value === f.value)) fields.push(f); };
    real.forEach((h, i) => {
      const next = real[i + 1]?.at ?? text.length; let stop = text.indexOf('\n', h.end); if (stop < 0) stop = text.length;
      if (h.L.kind === 'long' || !clean(text.slice(h.end, stop).replace(/^\s*\([^)\n]*\)/, ''))) { // địa chỉ dài: nối dòng sau nếu dòng đó không phải mục mới
        const e2 = text.indexOf('\n', stop + 1) < 0 ? text.length : text.indexOf('\n', stop + 1), line = text.slice(stop + 1, e2);
        if (line.trim() && !line.includes(':') && !/^\s*\d+[.)]/.test(line)) stop = e2;
      }
      const to = Math.min(stop, next); used.push([h.at, to]);
      const raw = text.slice(h.end, to).replace(/^\s*\([^)\n]*\)/, '').replace(/\s+\d{1,2}[.)]\s*$/, '');
      push({ label: h.L.label, ...shape(h.L.kind, raw) });
    });
    // Mục lạ: "Tên mục: giá trị"
    let pos = 0;
    for (const line of text.split('\n')) {
      const m = line.match(/^\s*(?:\d{1,2}[.)]\s*)?([^\s:\d][^:\d]{1,48}):\s+(\S.*)$/);
      if (m && !used.some(([a, b]) => a < pos + line.length && b > pos)) push({ label: clean(m[1]), value: clean(m[2]), sure: true });
      pos += line.length + 1;
    }
    if (!fields.some(f => f.label === 'Số định danh cá nhân')) { const m = text.match(/(?<!\d)\d{12}(?!\d)/); if (m && !fields.some(f => f.value === m[0])) push({ label: 'Số định danh cá nhân', value: m[0], sure: false }); }
    const guess = /to khai|thong tin cu tru/.test(low) ? 'to-khai' : /hop dong/.test(low) ? 'hop-dong' : /(?:^|\s)don (?:de nghi|xin)|giay /.test(low) ? 'khac' : '';
    return { fields, guess };
  }
  // CSV cho Excel: có BOM; số dài/bắt đầu bằng 0 giữ dạng chữ; chặn ô bị hiểu thành công thức.
  const cell = v => { v = String(v ?? ''); if (/^(0\d+|\d{12,})$/.test(v)) v = `="${v}"`; else if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return `"${v.replace(/"/g, '""')}"`; };
  const csv = rows => '\ufeff' + rows.map(r => r.map(cell).join(',') + '\r\n').join('');
  // ---- Đọc chữ trong file Word .docx (thực chất là file zip chứa XML), không cần thư viện ----
  async function docxText(bytes) {
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.length), LIMIT = 40e6; let e = bytes.length - 22;
    while (e >= 0 && v.getUint32(e, true) !== 0x06054b50) e--; if (e < 0) throw new Error('Không phải file .docx');
    let p = v.getUint32(e + 16, true);
    for (let i = v.getUint16(e + 10, true); i > 0; i--) {
      const size = v.getUint32(p + 20, true), nl = v.getUint16(p + 28, true), at = v.getUint32(p + 42, true), file = new TextDecoder().decode(bytes.subarray(p + 46, p + 46 + nl));
      if (file === 'word/document.xml') {
        const start = at + 30 + v.getUint16(at + 26, true) + v.getUint16(at + 28, true), raw = bytes.slice(start, start + size); let out = raw;
        if (v.getUint16(p + 10, true) === 8) { // giải nén, dừng nếu nội dung phình quá lớn
          const rd = new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader(), parts = []; let n = 0;
          for (let x; !(x = await rd.read()).done;) { n += x.value.length; if (n > LIMIT) { rd.cancel(); throw new Error('File quá lớn'); } parts.push(x.value); }
          out = new Uint8Array(await new Blob(parts).arrayBuffer());
        }
        return xmlText(new TextDecoder().decode(out));
      }
      p += 46 + nl + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
    }
    throw new Error('Không thấy nội dung');
  }
  function xmlText(xml) {
    const doc = new DOMParser().parseFromString(xml, 'application/xml'); if (doc.querySelector('parsererror')) throw new Error('XML hỏng');
    const W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main', lines = [];
    (function walk(node, line) {
      for (const c of node.childNodes) { if (c.nodeType !== 1) continue; const t = c.localName;
        if (t === 'Fallback' || t === 'del' || t === 'instrText') continue;
        if (c.namespaceURI === W && t === 'p') { const l = { s: '' }; walk(c, l); lines.push(...l.s.split('\n')); }
        else if (line && t === 't') line.s += c.textContent; else if (line && t === 'tab' && node.localName === 'r') line.s += '\t'; else if (line && (t === 'br' || t === 'cr')) line.s += '\n'; else if (line && t === 'noBreakHyphen') line.s += '-';
        else walk(c, line); }
    })(doc, null);
    return lines.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  }
  return { parse, csv, fold, docxText, TYPES };
})();

/* XỬ LÝ ẢNH: tìm viền giấy, làm phẳng, làm sáng, chấm chất lượng. Không đụng giao diện.
   Ảnh vào/ra có dạng {data: RGBA, width, height}. */
const KhoAnh = (() => {
  'use strict';
  const luma = (d, i) => (d[i] * 77 + d[i + 1] * 150 + d[i + 2] * 29) >> 8;
  const make = (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) });

  // Mặt phẳng thứ hai: trừ đi độ đậm màu, để thấy giấy trắng trên bàn sáng màu (gỗ vàng, khăn màu)
  const neutral = (d, i) => Math.max(0, luma(d, i) - 1.2 * (Math.max(d[i], d[i + 1], d[i + 2]) - Math.min(d[i], d[i + 1], d[i + 2])));
  // ---- Tìm viền: tách vùng sáng lớn nhất ở vài ngưỡng, bao lồi, rút về 4 góc, chọn bản khớp nhất ----
  function detectQuad(im) { // nên đưa ảnh nhỏ (cạnh dài khoảng 320)
    const E = edges(im), found = [search(im, luma), search(im, neutral)].filter(Boolean), list = [...found.map(c => c.quad), ...lineQuads(E)];
    let best = null, top = 0; for (const q of list) { const v = edgeScore(E, q); if (v > top) { top = v; best = q; } }
    if (best) return best; found.sort((x, y) => y.score - x.score); return found.length ? found[0].quad : null;
  }

  // ---- Dò theo đường mép: dùng được cả khi giấy và mặt bàn sáng gần bằng nhau ----
  // Hướng đổi sáng luôn chỉ vào phía sáng hơn (vào trong giấy), nên phân biệt được mép trái, trên, phải, dưới.
  function edges(im) {
    const { width: w, height: h, data } = im, n = w * h, a = new Float32Array(n), b = new Float32Array(n), gx = new Float32Array(n), gy = new Float32Array(n);
    for (let i = 0; i < n; i++) a[i] = luma(data, i * 4) * .7 + neutral(data, i * 4) * .3;
    for (let y = 1; y < h - 1; y++) for (let x = 1; x < w - 1; x++) { const i = y * w + x; b[i] = (a[i - w - 1] + a[i - w] + a[i - w + 1] + a[i - 1] + a[i] + a[i + 1] + a[i + w - 1] + a[i + w] + a[i + w + 1]) / 9; }
    for (let y = 3; y < h - 3; y++) for (let x = 3; x < w - 3; x++) { const i = y * w + x; gx[i] = b[i + 2] + b[i + 1] - b[i - 1] - b[i - 2]; gy[i] = b[i + 2 * w] + b[i + w] - b[i - w] - b[i - 2 * w]; }
    return { w, h, gx, gy };
  }
  const EDGE = 9;
  function lineQuads({ w, h, gx, gy }) {
    const A = 180, off = Math.ceil(Math.hypot(w, h)), R = off * 2 + 1, acc = new Float32Array(A * R), C = [], S = []; for (let t = 0; t < A; t++) { C[t] = Math.cos(t * Math.PI / 90); S[t] = Math.sin(t * Math.PI / 90); } // 180 hướng, mỗi hướng 2 độ
    for (let y = 3; y < h - 3; y++) for (let x = 3; x < w - 3; x++) { const i = y * w + x, m = Math.hypot(gx[i], gy[i]); if (m < EDGE) continue; const t0 = Math.round(Math.atan2(gy[i], gx[i]) * 90 / Math.PI), v = Math.min(m, 40) ** .5; for (let d = -3; d <= 3; d++) { const t = (t0 + d + A) % A; acc[t * R + Math.round(x * C[t] + y * S[t]) + off] += v; } }
    const side = mid => { const out = [], P = []; for (let d = -17; d <= 17; d++) { const t = (mid + d + A) % A; for (let r = 1; r < R - 1; r++) { const v = acc[t * R + r]; if (v > 40 && v >= acc[t * R + r - 1] && v >= acc[t * R + r + 1]) P.push([v, t, r - off]); } }
      P.sort((a, b) => b[0] - a[0]); for (const [v, t, r] of P) { if (out.length >= 7) break; const X = w / 2, Y = h / 2; if (out.some(o => { const dt = Math.abs(o.t - t); return Math.min(dt, A - dt) <= 4 && Math.abs((r - X * C[t] - Y * S[t]) - (o.r - X * C[o.t] - Y * S[o.t])) < 5; })) continue; out.push({ t, r }); } return out; };
    const [L, T, Rt, B] = [0, 45, 90, 135].map(side), cut = (a, b) => { const d = C[a.t] * S[b.t] - S[a.t] * C[b.t]; return Math.abs(d) < .2 ? null : [(a.r * S[b.t] - b.r * S[a.t]) / d, (C[a.t] * b.r - C[b.t] * a.r) / d]; }, out = [], ok = p => p && p[0] > -w * .04 && p[0] < w * 1.04 && p[1] > -h * .04 && p[1] < h * 1.04;
    for (const l of L) for (const t of T) { const p0 = cut(l, t); if (!ok(p0)) continue; for (const r of Rt) { const p1 = cut(t, r); if (!ok(p1) || p1[0] - p0[0] < w * .2) continue; for (const b of B) { const p2 = cut(r, b), p3 = cut(b, l); if (ok(p2) && ok(p3) && p3[1] - p0[1] > h * .15 && p2[1] - p1[1] > h * .15 && p2[0] - p3[0] > w * .2) out.push([p0, p1, p2, p3]); } } }
    return out.map(q => q.map(([x, y]) => [Math.min(w, Math.max(0, x)), Math.min(h, Math.max(0, y))]));
  }
  // Điểm của một khung: tỉ lệ chiều dài mỗi cạnh thật sự nằm trên mép giấy. Dòng chữ hay vân gỗ thì đứt đoạn nên điểm thấp.
  function edgeScore({ w, h, gx, gy }, q) {
    const area = polyArea(q) / (w * h); if (area < .12 || area > .97) return 0; let sum = 0, low = 1; const cx = q.reduce((s, p) => s + p[0], 0) / 4, cy = q.reduce((s, p) => s + p[1], 0) / 4;
    for (let i = 0; i < 4; i++) { const a = q[i], b = q[(i + 1) % 4], L = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1; let nx = -(b[1] - a[1]) / L, ny = (b[0] - a[0]) / L; if ((cx - a[0]) * nx + (cy - a[1]) * ny < 0) { nx = -nx; ny = -ny; } let hit = 0;
      for (let k = 0; k < 40; k++) { const s = .03 + .94 * k / 39, x = a[0] + (b[0] - a[0]) * s, y = a[1] + (b[1] - a[1]) * s; for (let o = -2; o <= 2; o++) { const X = Math.round(x + nx * o), Y = Math.round(y + ny * o); if (X < 0 || Y < 0 || X >= w || Y >= h) continue; const j = Y * w + X, d = gx[j] * nx + gy[j] * ny; if (d > EDGE * .7 && d > .85 * Math.hypot(gx[j], gy[j])) { hit++; break; } } }
      hit /= 40; sum += hit; if (hit < low) low = hit; }
    return low < .4 || sum / 4 < .62 ? 0 : sum / 4 + low * .3 + area * .35;
  }
  function search(im, tone) {
    const { width: w, height: h, data } = im, n = w * h, g = new Uint8Array(n), hist = new Uint32Array(256);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { let s = 0, c = 0;
      for (let dy = -2; dy <= 2; dy++) { const yy = y + dy; if (yy < 0 || yy >= h) continue; for (let dx = -2; dx <= 2; dx++) { const xx = x + dx; if (xx < 0 || xx >= w) continue; s += tone(data, (yy * w + xx) * 4); c++; } }
      hist[g[y * w + x] = (s / c) | 0]++; }
    let sum = 0; for (let i = 0; i < 256; i++) sum += i * hist[i];
    let wb = 0, sb = 0, otsu = 0, top = -1; for (let i = 0; i < 256; i++) { wb += hist[i]; if (!wb || wb === n) continue; sb += i * hist[i]; const v = wb * (n - wb) * (sb / wb - (sum - sb) / (n - wb)) ** 2; if (v > top) { top = v; otsu = i; } }
    let best = null;
    for (let t = Math.max(20, otsu - 60); t <= Math.min(235, otsu + 45); t += 7) { // quét nhiều ngưỡng vì bóng đổ làm giấy chỗ sáng chỗ tối
      const c = candidate(g, w, h, t); if (c && (!best || c.score > best.score)) best = c;
    }
    return best;
  }
  function candidate(g, w, h, t) {
    const n = w * h, lab = new Uint8Array(n), stack = new Int32Array(n); let big = null, size = 0;
    for (let s = 0; s < n; s++) { if (lab[s] || g[s] <= t) continue;
      let p = 0, q = 0; stack[q++] = s; lab[s] = 1; // danh sách vừa là hàng đợi vừa là kết quả
      while (p < q) { const i = stack[p++], x = i % w; if (x && !lab[i - 1] && g[i - 1] > t) { lab[i - 1] = 1; stack[q++] = i - 1; } if (x < w - 1 && !lab[i + 1] && g[i + 1] > t) { lab[i + 1] = 1; stack[q++] = i + 1; }
        if (i >= w && !lab[i - w] && g[i - w] > t) { lab[i - w] = 1; stack[q++] = i - w; } if (i + w < n && !lab[i + w] && g[i + w] > t) { lab[i + w] = 1; stack[q++] = i + w; } }
      if (q > size) { size = q; big = stack.slice(0, q); } }
    if (size < n * .1) return null;
    const lo = new Int32Array(h).fill(w), hi = new Int32Array(h).fill(-1); for (const i of big) { const x = i % w, y = (i / w) | 0; if (x < lo[y]) lo[y] = x; if (x > hi[y]) hi[y] = x; }
    const pts = []; let filled = 0; for (let y = 0; y < h; y++) if (hi[y] >= 0) { filled += hi[y] - lo[y] + 1; pts.push([lo[y], y], [hi[y] + 1, y]); }
    const quad = toQuad(hull(pts)); if (!quad) return null;
    const area = polyArea(quad), fit = filled / area; if (area < n * .12 || area > n * .97 || fit < .87 || fit > 1.12) return null;
    if (quad.some(([x, y]) => x < -w * .06 || x > w * 1.06 || y < -h * .06 || y > h * 1.06)) return null;
    // Trong phải sáng hơn ngoài rõ rệt, nếu không thì chỉ là đoán
    let a = 0, b = 0; for (let i = 0; i < n; i++) b += g[i]; for (const i of big) a += g[i]; const inside = a / size, outside = (b - a) / (n - size); if (inside - outside < 18) return null;
    return { quad: order(quad.map(([x, y]) => [Math.min(w, Math.max(0, x)), Math.min(h, Math.max(0, y))])), score: 1 - Math.abs(1 - fit) * 3 + Math.min(.15, area / n * .15) };
  }
  const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
  function hull(p) {
    p.sort((a, b) => a[0] - b[0] || a[1] - b[1]); const half = q => { const r = []; for (const x of q) { while (r.length > 1 && cross(r[r.length - 2], r[r.length - 1], x) <= 0) r.pop(); r.push(x); } r.pop(); return r; };
    return [...half(p), ...half(p.slice().reverse())];
  }
  const polyArea = p => Math.abs(p.reduce((s, a, i) => { const b = p[(i + 1) % p.length]; return s + a[0] * b[1] - a[1] * b[0]; }, 0)) / 2;
  function meet(a, b, c, d) { const x = (b[0] - a[0]) * (d[1] - c[1]) - (b[1] - a[1]) * (d[0] - c[0]); if (Math.abs(x) < 1e-9) return null; const t = ((c[0] - a[0]) * (d[1] - c[1]) - (c[1] - a[1]) * (d[0] - c[0])) / x; return t < 1 ? null : [a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1])]; }
  function toQuad(p) { // bỏ dần cạnh nào làm hình phình ra ít nhất, đến khi còn 4 góc
    p = p.slice(); while (p.length > 4) { let low = Infinity, at = -1, pt = null; const n = p.length;
      for (let i = 0; i < n; i++) { const a = p[(i + n - 1) % n], b = p[i], c = p[(i + 1) % n], d = p[(i + 2) % n], m = meet(a, b, d, c); if (!m) continue; const s = Math.abs(cross(b, c, m)) / 2; if (s < low) { low = s; at = i; pt = m; } }
      if (at < 0) return null; p[at] = pt; p.splice((at + 1) % n, 1); }
    return p.length === 4 ? p : null;
  }
  function order(q) { // trên-trái, trên-phải, dưới-phải, dưới-trái
    const cx = q.reduce((s, p) => s + p[0], 0) / 4, cy = q.reduce((s, p) => s + p[1], 0) / 4, r = q.slice().sort((a, b) => Math.atan2(a[1] - cy, a[0] - cx) - Math.atan2(b[1] - cy, b[0] - cx));
    let k = 0; r.forEach((p, i) => { if (p[0] + p[1] < r[k][0] + r[k][1]) k = i; }); return [0, 1, 2, 3].map(i => r[(k + i) % 4]);
  }

  // ---- Bám sát mép giấy: dò điểm đổi sáng mạnh nhất quanh từng cạnh rồi kẻ lại đường thẳng (ảnh khoảng 1000 điểm) ----
  function refineQuad(im, quad) {
    const { width: w, height: h, data } = im, R = Math.max(6, Math.round(Math.hypot(w, h) * .018)), cx = quad.reduce((s, p) => s + p[0], 0) / 4, cy = quad.reduce((s, p) => s + p[1], 0) / 4;
    const at = (x, y) => { x = Math.round(x); y = Math.round(y); return x < 0 || y < 0 || x >= w || y >= h ? -1 : Math.min(luma(data, (y * w + x) * 4), 255); };
    const sides = quad.map((a, i) => { const b = quad[(i + 1) % 4], L = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1, tx = (b[0] - a[0]) / L, ty = (b[1] - a[1]) / L; let nx = -ty, ny = tx; if ((cx - a[0]) * nx + (cy - a[1]) * ny < 0) { nx = -nx; ny = -ny; } // n hướng vào trong giấy
      const pts = []; for (let k = 0; k < 48; k++) { const s = L * (.05 + .9 * k / 47), x = a[0] + tx * s, y = a[1] + ty * s, v = [];
        for (let o = -R - 3; o <= R + 3; o++) { let m = 0, c = 0; for (let e = -2; e <= 2; e++) { const q = at(x + nx * o + tx * e, y + ny * o + ty * e); if (q >= 0) { m += q; c++; } } v.push(c ? m / c : -1); }
        let top = 0, best = null; for (let o = -R; o <= R; o++) { const j = o + R + 3; if (v[j - 3] < 0 || v[j + 3] < 0) continue; const g = v[j + 1] + v[j + 2] + v[j + 3] - v[j - 1] - v[j - 2] - v[j - 3]; if (g > top) { top = g; best = o; } }
        if (best !== null && top > 45) pts.push([s, best]); }
      if (pts.length < 20) return [a, b];
      let line = [0, 0], use = pts; for (let it = 0; it < 6; it++) { // bình phương nhỏ nhất, bỏ dần điểm lệch
        const n = use.length, ms = use.reduce((q, p) => q + p[0], 0) / n, mo = use.reduce((q, p) => q + p[1], 0) / n; let ss = 0, so = 0; for (const p of use) { ss += (p[0] - ms) ** 2; so += (p[0] - ms) * (p[1] - mo); } const m = ss ? so / ss : 0; line = [mo - m * ms, m];
        const err = pts.map(p => Math.abs(p[1] - line[0] - line[1] * p[0])), lim = Math.max(1.5, err.slice().sort((x, y) => x - y)[pts.length >> 1] * 2.2), keep = pts.filter((_, j) => err[j] <= lim); if (keep.length < 14) break; use = keep; }
      if (use.length < pts.length * .45) return [a, b]; const p = s => { const o = line[0] + line[1] * s; return [a[0] + tx * s + nx * o, a[1] + ty * s + ny * o]; }; return [p(0), p(L)]; });
    const out = quad.map((p, i) => { const [a, b] = sides[(i + 3) % 4], [c, d] = sides[i], x = (b[0] - a[0]) * (d[1] - c[1]) - (b[1] - a[1]) * (d[0] - c[0]); if (Math.abs(x) < 1e-6) return p; const t = ((c[0] - a[0]) * (d[1] - c[1]) - (c[1] - a[1]) * (d[0] - c[0])) / x; return [a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1])]; });
    return out.map((p, i) => Math.hypot(p[0] - quad[i][0], p[1] - quad[i][1]) > R * 2.5 ? quad[i] : p);
  }

  // ---- Đo độ nghiêng của các dòng chữ (độ). Không đủ chữ hoặc không rõ thì trả 0 ----
  function skew(im) { // ảnh khoảng 800–1000 điểm là đủ
    const k = Math.max(1, Math.floor(Math.max(im.width, im.height) / 900)), w = (im.width / k) | 0, h = (im.height / k) | 0, s = make(w, h); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const i = (y * k * im.width + x * k) * 4, j = (y * w + x) * 4; for (let c = 0; c < 4; c++) s.data[j + c] = im.data[i + c]; }
    const { m, gw, cell } = paperMap(s), X = [], Y = []; for (let y = (h * .04) | 0; y < h * .96; y++) for (let x = (w * .04) | 0; x < w * .96; x++) if (s.data[(y * w + x) * 4 + 1] < .72 * m[1][((y / cell) | 0) * gw + ((x / cell) | 0)]) { X.push(x); Y.push(y); }
    if (X.length < w * h * .004 || X.length > w * h * .4) return 0;
    const step = Math.max(1, Math.floor(X.length / 40000)), H = new Float64Array(h + w), score = deg => { H.fill(0); const t = Math.tan(deg * Math.PI / 180), o = w / 2; for (let i = 0; i < X.length; i += step) { const r = Y[i] - X[i] * t + o; const f = r | 0; if (f >= 0 && f < H.length - 1) { H[f] += 1 - (r - f); H[f + 1] += r - f; } } let q = 0; for (let i = 1; i < H.length; i++) q += (H[i] - H[i - 1]) ** 2; return q; };
    let best = 0, top = 0, sum = 0, n = 0; for (let d = -9; d <= 9; d += .5) { const q = score(d); sum += q; n++; if (q > top) { top = q; best = d; } } if (top < sum / n * 1.35 || Math.abs(best) > 8.6) return 0;
    for (let d = best - .45, b0 = best; d <= b0 + .46; d += .15) { const q = score(d); if (q > top) { top = q; best = d; } } return Math.abs(best) < .15 ? 0 : best;
  }

  // ---- Làm phẳng: phép chiếu từ 4 góc về hình chữ nhật, nội suy song tuyến ----
  // a4: giấy có tỉ lệ gần A4 thì đưa về đúng A4. tilt: độ nghiêng dòng chữ cần xoay lại; phần xoay lòi ra ngoài giấy để trắng.
  function warp(im, quad, maxSide, { a4 = false, tilt = 0 } = {}) {
    const [p0, p1, p2, p3] = quad, len = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1]);
    let W = Math.max(len(p0, p1), len(p3, p2)), H = Math.max(len(p0, p3), len(p1, p2)); const ra = Math.max(W, H) / Math.min(W, H); if (a4 && ra > 1.29 && ra < 1.53) { if (H > W) { W = Math.max(W, H / Math.SQRT2); H = W * Math.SQRT2; } else { H = Math.max(H, W / Math.SQRT2); W = H * Math.SQRT2; } } const k = Math.min(1, maxSide / Math.max(W, H)); W = Math.max(8, Math.round(W * k)); H = Math.max(8, Math.round(H * k));
    const dx1 = p1[0] - p2[0], dx2 = p3[0] - p2[0], dx3 = p0[0] - p1[0] + p2[0] - p3[0], dy1 = p1[1] - p2[1], dy2 = p3[1] - p2[1], dy3 = p0[1] - p1[1] + p2[1] - p3[1], det = dx1 * dy2 - dx2 * dy1 || 1e-9;
    const G = (dx3 * dy2 - dx2 * dy3) / det, K = (dx1 * dy3 - dx3 * dy1) / det, a = p1[0] - p0[0] + G * p1[0], b = p3[0] - p0[0] + K * p3[0], d = p1[1] - p0[1] + G * p1[1], e = p3[1] - p0[1] + K * p3[1];
    const out = make(W, H), o = out.data, s = im.data, w = im.width, mx = w - 1.001, my = im.height - 1.001;
    const T = tilt * Math.PI / 180, ct = Math.cos(T), st = Math.sin(T);
    for (let y = 0, j = 0; y < H; y++) for (let x = 0; x < W; x++, j += 4) { { const X = x + .5 - W / 2, Y = y + .5 - H / 2, u = (X * ct - Y * st) / W + .5, v = (X * st + Y * ct) / H + .5; if (u < 0 || v < 0 || u > 1 || v > 1) { o[j] = o[j + 1] = o[j + 2] = o[j + 3] = 255; continue; } const z = 1 / (G * u + K * v + 1);
      const sx = Math.min(mx, Math.max(0, (a * u + b * v + p0[0]) * z - .5)), sy = Math.min(my, Math.max(0, (d * u + e * v + p0[1]) * z - .5)), ix = sx | 0, iy = sy | 0, fx = sx - ix, fy = sy - iy, i = (iy * w + ix) * 4, q = i + w * 4;
      const A = (1 - fx) * (1 - fy), B = fx * (1 - fy), C = (1 - fx) * fy, D = fx * fy;
      o[j] = s[i] * A + s[i + 4] * B + s[q] * C + s[q + 4] * D; o[j + 1] = s[i + 1] * A + s[i + 5] * B + s[q + 1] * C + s[q + 5] * D; o[j + 2] = s[i + 2] * A + s[i + 6] * B + s[q + 2] * C + s[q + 6] * D; o[j + 3] = 255; } }
    return out;
  }

  // ---- Làm sáng: ước lượng độ sáng nền giấy từng vùng rồi chia ra, nên bóng đổ biến mất còn mực và dấu đỏ giữ nguyên ----
  function paperMap(im) {
    const { width: w, height: h, data } = im, cell = Math.max(12, Math.round(Math.max(w, h) / 48)), gw = Math.ceil(w / cell), gh = Math.ceil(h / cell); let m = [0, 1, 2].map(() => new Float32Array(gw * gh));
    const hist = new Uint32Array(64), step = Math.max(1, cell >> 4);
    for (let c = 0; c < 3; c++) for (let gy = 0; gy < gh; gy++) for (let gx = 0; gx < gw; gx++) { hist.fill(0); let n = 0;
      for (let y = gy * cell; y < Math.min(h, (gy + 1) * cell); y += step) for (let x = gx * cell; x < Math.min(w, (gx + 1) * cell); x += step) { hist[data[(y * w + x) * 4 + c] >> 2]++; n++; }
      let k = 63, s = 0; while (k > 0 && (s += hist[k]) < n * .2) k--; m[c][gy * gw + gx] = k * 4 + 2; }
    const each = (src, f) => { const r = new Float32Array(src.length); for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) { const v = []; for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) { const X = x + dx, Y = y + dy; if (X >= 0 && X < gw && Y >= 0 && Y < gh) v.push(src[Y * gw + X]); } r[y * gw + x] = f(v); } return r; };
    const avg = v => v.reduce((a, b) => a + b) / v.length;
    m = m.map(ch => { const floor = Float32Array.from(ch).sort()[Math.floor(ch.length * .9)] * .33; let r = each(ch, v => Math.max(...v)); r = each(each(r, avg), avg); return r.map(v => Math.max(v, floor, 12)); });
    return { m, gw, gh, cell };
  }
  function sharpen(im, amount) { // làm nét trên độ sáng, không làm lệch màu; bỏ qua chênh lệch nhỏ để không nổi hạt
    const { width: w, height: h, data: s } = im, n = w * h, g = new Float32Array(n), t = new Float32Array(n), out = make(w, h), o = out.data; for (let i = 0; i < n; i++) g[i] = luma(s, i * 4);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const i = y * w + x, a = x > 1 ? 2 : x, b = x < w - 2 ? 2 : w - 1 - x; t[i] = (g[i] * 2 + g[i - (a && 1)] * 1.5 + g[i + (b && 1)] * 1.5 + g[i - a] + g[i + b]) / 7; }
    for (let y = 0; y < h; y++) { const a = (y > 1 ? 2 : y) * w, b = (y < h - 2 ? 2 : h - 1 - y) * w, a1 = y ? w : 0, b1 = y < h - 1 ? w : 0; for (let x = 0; x < w; x++) { const i = y * w + x, j = i * 4; let d = g[i] - (t[i] * 2 + t[i - a1] * 1.5 + t[i + b1] * 1.5 + t[i - a] + t[i + b]) / 7; d = d > 3 ? (d - 3) * amount * .5 : d < -3 ? (d + 3) * amount : 0; o[j] = s[j] + d; o[j + 1] = s[j + 1] + d; o[j + 2] = s[j + 2] + d; o[j + 3] = 255; } }
    return out;
  }
  function enhance(im, mode, bright = 0) { // mode: auto | bw | color; bright: -50..50
    const { width: w, height: h } = im, out = make(w, h), o = out.data; let s = im.data;
    if (mode === 'color') { const g = 1 + bright * .009, L = new Uint8ClampedArray(256).map((_, i) => i * g); for (let i = 0; i < s.length; i += 4) { o[i] = L[s[i]]; o[i + 1] = L[s[i + 1]]; o[i + 2] = L[s[i + 2]]; o[i + 3] = 255; } return out; }
    const { m, gw, gh, cell } = paperMap(im); s = sharpen(im, 1.9).data; const N = 1024, bw = mode === 'bw', white = (bw ? .82 : .965) - bright * .003, black = (bw ? .5 : .14) - bright * .002, gamma = (bw ? 1.1 : 1.35) * Math.pow(2, -bright / 50), PAPER = bw ? 255 : 250;
    const L = new Uint8ClampedArray(N + 1).map((_, i) => PAPER * Math.pow(Math.min(1, Math.max(0, (i / N * 1.25 - black) / (white - black))), gamma)); // chỉ số = tỉ lệ so với nền giấy, tối đa 1.25
    const row = [0, 1, 2].map(() => new Float32Array(gw)), k = N / 1.25;
    for (let y = 0, j = 0; y < h; y++) { const gy = Math.min(gh - 1, Math.max(0, (y + .5) / cell - .5)), y0 = gy | 0, y1 = Math.min(gh - 1, y0 + 1), fy = gy - y0;
      for (let c = 0; c < 3; c++) for (let x = 0; x < gw; x++) row[c][x] = m[c][y0 * gw + x] * (1 - fy) + m[c][y1 * gw + x] * fy;
      for (let x = 0; x < w; x++, j += 4) { const gx = Math.min(gw - 1, Math.max(0, (x + .5) / cell - .5)), x0 = gx | 0, x1 = Math.min(gw - 1, x0 + 1), fx = gx - x0, at = c => Math.min(N, s[j + c] / (row[c][x0] * (1 - fx) + row[c][x1] * fx) * k) | 0;
        if (bw) o[j] = o[j + 1] = o[j + 2] = L[(at(0) * .3 + at(1) * .59 + at(2) * .11) | 0]; else { o[j] = L[at(0)]; o[j + 1] = L[at(1)]; o[j + 2] = L[at(2)]; } o[j + 3] = 255; } }
    return out;
  }

  // ---- Chấm chất lượng ảnh chụp, trả về danh sách: dark | glare | blur ----
  function quality(im) {
    const k = Math.max(1, Math.floor(Math.max(im.width, im.height) / 1000)), w = (im.width / k) | 0, h = (im.height / k) | 0, g = new Float32Array(w * h), H = new Uint32Array(256); let clip = 0;
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { let v = 0; for (let b = 0; b < k; b++) for (let a = 0; a < k; a++) v += luma(im.data, ((y * k + b) * im.width + x * k + a) * 4); v /= k * k; g[y * w + x] = v; H[v | 0]++; if (v >= 252) clip++; }
    const pc = q => { let s = 0, i = 0; while (i < 255 && (s += H[i]) < w * h * q) i++; return i; }, out = [];
    if (pc(.75) < 70) out.push('dark'); clip /= w * h; if (clip > .04 && clip < .6) out.push('glare');
    // Độ sắc: mép chữ phải chuyển sáng/tối trong một hai điểm ảnh. Đo ở vùng giữa để tránh mép giấy.
    const D = new Uint32Array(256); let n = 0; for (let y = (h * .15) | 0; y < h * .85; y++) for (let x = (w * .15) | 0; x < w * .85; x++) { const i = y * w + x; D[Math.min(255, Math.max(Math.abs(g[i] - g[i + 1]), Math.abs(g[i] - g[i + w])) | 0)]++; n++; }
    let s = 0, d = 255; while (d > 0 && (s += D[d]) < n * .004) d--; const range = pc(.9) - pc(.02); if (!out.includes('dark') && range > 50 && d / range < .16) out.push('blur');
    return out;
  }
  return { detectQuad, refineQuad, skew, warp, enhance, quality };
})();
/* ===================== PHẦN B. DÙNG CHUNG ===================== */
const TINH_TRANG = ['Chưa xử lý', 'Đang xử lý', 'Đã xong'], SAP_HAN_NGAY = 3;
const APP_URL = /^https?:$/.test(location.protocol) ? new URL('dien-thoai.html', location.href).href.split('#')[0] : 'https://mitdzai01.github.io/sohoso/dien-thoai.html';
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = t => String(t ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const two = n => String(n).padStart(2, '0'), isoDay = (d = new Date()) => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
const dmy = s => { const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(s || ''); return m ? `${m[3]}/${m[2]}/${m[1]}` : ''; };
const toIso = s => { const m = /^(\d{2})\/(\d{2})\/(\d{4})$/.exec(s || ''); return m ? `${m[3]}-${m[2]}-${m[1]}` : ''; };
const newId = () => [...crypto.getRandomValues(new Uint8Array(16))].map(x => two(x.toString(16))).join('').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
const clean = (t, n) => String(t ?? '').normalize('NFC').replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, ' ').trim().slice(0, n);
const okDate = t => /^\d{4}-\d{2}-\d{2}$/.test(t || '') ? t : '';
const fold = t => KhoDoc.fold(String(t ?? '').normalize('NFC'));
const ls = { get: k => { try { return localStorage.getItem('a5v.' + k); } catch { return null; } }, set: (k, v) => { try { v == null ? localStorage.removeItem('a5v.' + k) : localStorage.setItem('a5v.' + k, v); } catch { /* bị chặn */ } } };
const PATH = { menu: 'M14 6l6 6-6 6', search: 'M17 11a6 6 0 11-12 0 6 6 0 0112 0zM16 16l4 4', book: 'M6 3.5h11A1.500 1.500 0 0118.500 5v14a1.500 1.500 0 01-1.500 1.500H6zM9.500 8.500H15M9.500 12H15M4 7.500h3M4 12h3M4 16.500h3', doc: 'M7 3.500h7L18.500 8v12.500H7zM14 3.500V8h4.500M10 12.500h5.500M10 16h5.500', folder: 'M3.500 7A1.500 1.500 0 015 5.500h4L11 8h8a1.500 1.500 0 011.500 1.500v8A1.500 1.500 0 0119 19H5a1.500 1.500 0 01-1.500-1.500z',
  cam: 'M4 8.500A1.500 1.500 0 015.500 7H8l1.500-2h5L16 7h2.500A1.500 1.500 0 0120 8.500V17a1.500 1.500 0 01-1.500 1.500h-13A1.500 1.500 0 014 17zM15.200 12.600a3.200 3.200 0 11-6.400 0 3.200 3.200 0 016.400 0z', send: 'M20 4L10.500 13.500M20 4l-6 16-3.500-6.500L4 10z', cog: 'M4 7h9M17 7h3M4 17h3M11 17h9M17 7a2 2 0 11-4 0 2 2 0 014 0zM11 17a2 2 0 11-4 0 2 2 0 014 0z',
  lock: 'M7.500 10.500h9A2.500 2.500 0 0119 13v4.500a2.500 2.500 0 01-2.500 2.500h-9A2.500 2.500 0 015 17.500V13a2.500 2.500 0 012.500-2.500zM8.500 10.500V8a3.500 3.500 0 017 0v2.500', hide: 'M4 12h16M10 6l-6 6 6 6', imp: 'M12 3.500v10M8 10l4 4 4-4M4.500 15v3.500a2 2 0 002 2h11a2 2 0 002-2V15', crop: 'M7 3v14h14M3 7h14v14', rot: 'M19 12a7 7 0 11-2.500-5.400M19 4v4h-4', left: 'M19 12H5M11 6l-6 6 6 6', right: 'M5 12h14M13 6l6 6-6 6', bin: 'M5 7h14M10 7V4.500h4V7M7 7l1 13h8l1-13', x: 'M6 6l12 12M18 6L6 18', plus: 'M12 5v14M5 12h14' };
const icon = n => `<svg class="a5i" viewBox="0 0 24 24" aria-hidden="true"><path d="${PATH[n]}"/></svg>`;

document.head.insertAdjacentHTML('beforeend', `<style id="a5v-css">
.a5i{width:22px;height:22px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.a5v [hidden],.a5p[hidden],.a5q[hidden]{display:none!important}
.a5v,.a5p,.a5q,.a5d{--ink:var(--text);font-size:16px;line-height:1.45;color:var(--text)}
.a5v button,.a5p button,.a5d button,.a5v select,.a5v input,.a5p input,.a5p select,.a5p textarea{font:inherit;color:inherit}
.a5v :focus-visible,.a5p :focus-visible,.a5d :focus-visible,#a5rail :focus-visible{outline:3px solid #e0a93b;outline-offset:2px}
.a5b{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;padding:0 18px;border-radius:14px;border:1px solid var(--line);background:var(--card);font-weight:600;cursor:pointer}
.a5b.p{background:var(--pri);border-color:var(--pri);color:#fff}.a5b.g{background:#e9c46a;border-color:#e9c46a;color:#3d2f08}.a5b.r{color:var(--red)}.a5b:disabled{opacity:.5}
.a5b.w{width:100%}
.a5seg{display:flex;background:var(--card);border:1px solid var(--line);border-radius:22px;padding:3px;margin-bottom:12px;max-width:420px}
.a5seg button{flex:1;min-height:40px;border:0;border-radius:19px;background:none;cursor:pointer}.a5seg [aria-pressed=true]{background:var(--pri);color:#fff;font-weight:600}
.a5f{width:100%;min-height:44px;border:1px solid var(--line);border-radius:12px;padding:9px 12px;background:var(--field,#fff);font-size:16px}
textarea.a5f{resize:vertical;line-height:1.45}
.a5l{display:block;font-size:14px;color:var(--muted);margin:12px 0 5px}
.a5ch{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 12px}.a5ch button{border:1px solid var(--line);background:var(--card);border-radius:18px;min-height:36px;padding:0 13px;cursor:pointer;font-size:14.5px}.a5ch [aria-pressed=true]{background:var(--pri);color:#fff;border-color:var(--pri)}
.a5list{display:grid;gap:10px}
.a5c{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:13px 15px;min-width:0}
.a5c h3{margin:0;font-size:16.5px;font-weight:600;overflow-wrap:anywhere;line-height:1.35}.a5c p{margin:4px 0 0;overflow-wrap:anywhere}.a5c small,.a5s{color:var(--muted);font-size:14px}
.a5row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}
.a5pl{border:0;border-radius:14px;min-height:32px;padding:3px 12px;font-size:14px;font-weight:600;background:var(--line-2);display:inline-flex;align-items:center;gap:6px}
.a5pl.t0{background:var(--t-new-bg);color:var(--t-new)}.a5pl.t1{background:var(--t-doing-bg);color:var(--t-doing)}.a5pl.t2{background:var(--t-done-bg);color:var(--t-done)}.a5pl.late{background:var(--red-soft);color:var(--red)}.a5pl.file{background:var(--pri-soft);color:var(--pri);cursor:pointer;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.a5empty{text-align:center;color:var(--muted);padding:44px 18px}.a5empty b{display:block;color:var(--text);font-size:17px;margin-bottom:6px}
.a5p{position:fixed;inset:0;z-index:28;background:var(--bg);display:flex;flex-direction:column;animation:a5up .25s cubic-bezier(.2,.8,.3,1)}
@keyframes a5up{from{transform:translateY(40px);opacity:0}}
.a5p>header{display:flex;align-items:center;gap:10px;padding:calc(env(safe-area-inset-top) + 10px) 14px 10px;background:var(--side);color:#fff}.a5p>header h2{flex:1;margin:0;font-size:18px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.a5p>header button{border:0;background:rgba(255,255,255,.15);color:#fff;border-radius:50%;width:42px;height:42px;display:grid;place-items:center;cursor:pointer}
.a5p>.b{flex:1;overflow:auto;padding:14px 16px 30px;-webkit-overflow-scrolling:touch}.a5p>footer{display:flex;gap:10px;padding:10px 14px calc(env(safe-area-inset-bottom) + 12px);border-top:1px solid var(--line);background:var(--card)}.a5p>footer .a5b{flex:1}
.a5two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 12px}.a5two .full{grid-column:1/-1}
.a5pg{position:relative;margin-bottom:12px}.a5pg img{display:block;width:100%;border-radius:10px;border:1px solid var(--line);background:#fff}.a5pg button{position:absolute;right:10px;top:10px}
.a5th{width:54px;height:72px;border-radius:9px;background:var(--line-2) center/cover;border:1px solid var(--line);flex:none;display:grid;place-items:center;font-size:12px;font-weight:700;color:var(--muted)}
.a5doc{display:flex;gap:13px;align-items:center;width:100%;text-align:left;cursor:pointer}.a5doc>span:last-child{min-width:0;flex:1}.a5doc input{width:24px;height:24px;flex:none;accent-color:#2f6f6b}
.a5drop{border:2px dashed var(--pri);background:var(--pri-soft);border-radius:18px;padding:26px 16px;text-align:center;cursor:pointer}.a5drop b{display:block;font-size:17px}.a5drop.on{outline:4px solid var(--pri)}
.a5log{list-style:none;padding:0;margin:12px 0 0;display:grid;gap:6px}.a5log li{padding:9px 13px;border-radius:11px;background:var(--line-2);overflow-wrap:anywhere}.a5log .ok{color:var(--t-done)}.a5log .bad{color:var(--red)}
.a5code{font-size:22px;font-weight:700;letter-spacing:.03em;margin:8px 0}
.a5d{border:0;border-radius:22px;padding:22px;width:min(410px,calc(100vw - 36px));background:var(--card)}.a5d::backdrop{background:rgba(15,32,33,.6)}.a5d p{margin:0 0 6px}.a5d .a5b{width:100%;margin-top:10px}
#a5note{position:fixed;left:50%;transform:translateX(-50%);bottom:calc(env(safe-area-inset-bottom) + 30px);z-index:45;background:#1b3133;color:#fff;border:1px solid rgba(255,255,255,.3);border-radius:16px;padding:12px 18px;max-width:86vw;text-align:center;font-size:15px}
/* --- quét --- */
.a5q{position:fixed;inset:0;z-index:40;background:#000;color:#fff}.a5q video,#a5ov{position:absolute;inset:0;width:100%;height:100%;object-fit:contain}
#a5cam-hint{position:absolute;margin:auto;left:68px;right:68px;width:max-content;max-width:calc(100vw - 136px);text-align:center;font-size:15px;top:calc(16px + env(safe-area-inset-top));background:rgba(0,0,0,.6);border-radius:16px;padding:9px 16px}
#a5cam-close{position:absolute;z-index:1;left:14px;top:calc(12px + env(safe-area-inset-top));width:46px;height:46px;border:0;border-radius:50%;background:rgba(0,0,0,.6);color:#fff;display:grid;place-items:center}
.a5q .bar5{position:absolute;left:0;right:0;bottom:0;padding:18px 26px calc(24px + env(safe-area-inset-bottom));display:flex;align-items:center;justify-content:space-between;background:rgba(0,0,0,.45)}
#a5cam-done{width:92px;height:48px;border:0;border-radius:16px;background:rgba(255,255,255,.22);color:#fff;font-weight:600;font-size:16px}
#a5shot{width:78px;height:78px;border-radius:50%;border:6px solid #fff;background:#e9c46a;padding:0}#a5shot:active{transform:scale(.92)}#a5shot:disabled{opacity:.4}
#a5cam-thumb{position:relative;width:62px;height:82px;margin-right:30px;border:2px solid #fff;border-radius:12px;background:rgba(255,255,255,.15);padding:0;color:#fff}#a5cam-thumb:disabled{opacity:.35}#a5cam-thumb img{width:100%;height:100%;object-fit:cover;border-radius:9px;display:block;animation:a5pop .45s cubic-bezier(.2,1.4,.4,1)}#a5cam-thumb b{position:absolute;right:-11px;top:-11px;min-width:26px;height:26px;line-height:26px;border-radius:13px;background:#e9c46a;color:#3d2f08;font-size:15px;padding:0 5px}
@keyframes a5pop{from{transform:translate(28vw,-34vh) scale(4);opacity:.4}}
#a5edit{background:var(--bg);color:var(--text);display:flex;flex-direction:column;gap:9px;padding:calc(env(safe-area-inset-top) + 10px) 14px calc(env(safe-area-inset-bottom) + 10px)}
#a5edit .t5{display:flex;align-items:center}#a5edit .t5 h2{flex:1;margin:0;font-size:20px}.a5stage{position:relative;flex:1;min-height:0;display:grid;grid-template:minmax(0,1fr)/minmax(0,1fr);place-items:center;touch-action:none}.a5stage canvas{max-width:100%;max-height:100%;border-radius:8px;display:block}
.a5hd{position:absolute;width:48px;height:48px;margin:-24px 0 0 -24px;border:0;padding:0;background:none;display:grid;place-items:center;touch-action:none}.a5hd::after{content:"";width:26px;height:26px;border-radius:50%;background:#e9c46a;border:3px solid #fff;box-shadow:0 0 0 2px #12281f}
#a5edit input[type=range]{width:100%;height:32px;margin:0;accent-color:#2f6f6b}.a5tools{display:flex;gap:4px}.a5tools button{flex:1;border:0;background:none;color:inherit;border-radius:14px;min-height:56px;font-size:13px;display:grid;place-items:center;align-content:center;gap:2px;padding:0}.a5tools [aria-pressed=true]{background:var(--pri-soft)}.a5tools :disabled{opacity:.3}
/* --- thanh bên trên iPhone --- */
body.a5ph{padding-left:76px}body.a5ph.a5hide{padding-left:0}body.a5ph .bar{left:86px}body.a5ph.a5hide .bar{left:12px}
body.a5on>.top,body.a5on>.chips,body.a5on>.meta,body.a5on>.list,body.a5on>#pendBar{display:none!important}
#a5rail{position:fixed;z-index:20;left:7px;top:calc(env(safe-area-inset-top) + 7px);bottom:calc(env(safe-area-inset-bottom) + 7px);width:62px;border-radius:32px;background:linear-gradient(185deg,rgba(18,58,60,.93),rgba(24,44,44,.94) 55%,rgba(58,44,24,.94));-webkit-backdrop-filter:blur(18px);backdrop-filter:blur(18px);border:1px solid rgba(255,255,255,.35);color:#fff;transition:width .32s cubic-bezier(.3,1.2,.5,1);font-size:16px}
#a5rail.o{width:262px;box-shadow:0 10px 40px rgba(10,25,25,.4)}body.a5hide #a5rail{display:none}
#a5rail .in{height:100%;display:flex;flex-direction:column;gap:3px;padding:9px 7px;overflow:hidden auto;scrollbar-width:none;border-radius:32px}
#a5rail button{font:inherit;color:#fff;border:1px solid transparent;background:none;cursor:pointer}
#a5rail .n{position:relative;display:flex;align-items:center;gap:14px;min-height:46px;width:100%;padding:0 11px;border-radius:23px;white-space:nowrap;text-align:left;flex:none}
#a5rail .n[aria-current=page]{background:rgba(255,255,255,.2);border-color:rgba(255,255,255,.6)}#a5rail .n span{flex:1;opacity:0;transition:opacity .2s}#a5rail.o .n span,#a5rail.o .lg div{opacity:1}
#a5rail .n b{position:absolute;left:27px;top:3px;background:#e5533d;font-size:11.5px;min-width:18px;height:18px;line-height:18px;border-radius:9px;text-align:center;padding:0 4px}#a5rail.o .n b{position:static;font-size:13px;height:22px;line-height:22px;min-width:22px;border-radius:11px}
#a5rail .n.scan{background:#e9c46a;color:#3d2f08}#a5rail hr{border:0;border-top:1px solid rgba(255,255,255,.28);margin:6px 12px;width:auto;flex:none}
#a5rail .lg{display:flex;align-items:center;gap:12px;padding:1px 1px 8px;flex:none;white-space:nowrap}#a5rail .lg i{width:44px;height:44px;border-radius:14px;background:#e9c46a;color:#2f4a4c;display:grid;place-items:center;font-style:normal;font-weight:800;flex:none}#a5rail .lg div{opacity:0;transition:opacity .2s;font-weight:700}#a5rail .lg small{display:block;font-weight:400;color:#c9dcda}
#a5tg{position:absolute;z-index:2;right:-18px;top:17px;width:28px;height:28px;padding:0!important;border-radius:50%;background:#fff!important;color:#2f4a4c!important;display:grid;place-items:center;box-shadow:0 2px 8px rgba(0,0,0,.25)}#a5tg::after{content:"";position:absolute;inset:-8px}#a5tg svg{width:16px;transition:transform .3s}#a5rail.o #a5tg svg{transform:rotate(180deg)}
#a5shade{position:fixed;inset:0;z-index:19;background:rgba(15,32,33,.45);border:0}#a5peek{position:fixed;z-index:20;left:0;bottom:calc(env(safe-area-inset-bottom) + 110px);width:30px;height:58px;border:0;border-radius:0 16px 16px 0;background:#2f4a4c;color:#fff;display:grid;place-items:center;padding:0}
.a5phone{padding:calc(env(safe-area-inset-top) + 14px) 14px 110px 14px;min-height:100vh}.a5phone h1{font-size:23px;line-height:1.25;margin:0 0 12px;font-weight:700}
#a5fab{position:fixed;z-index:18;right:16px;bottom:calc(env(safe-area-inset-bottom) + 18px);min-height:56px;border-radius:28px;padding:0 22px;box-shadow:0 8px 24px rgba(30,40,30,.25)}
@media (min-width:900px){.a5p.pcp{left:auto;width:min(720px,94vw);z-index:39;box-shadow:-12px 0 50px rgba(20,30,30,.3)}.pc5 .a5c{border-radius:14px}}
@media (max-width:520px){.a5two.n1{grid-template-columns:minmax(0,1fr)}}
html.dark .a5b.p,html.dark .a5seg [aria-pressed=true],html.dark .a5ch [aria-pressed=true]{background:#2f7a74;border-color:#2f7a74;color:#fff}
@media (prefers-reduced-motion:reduce){.a5p,#a5rail,#a5cam-thumb img{animation:none;transition:none}}
</style>`);

/* ---------- hộp thoại, thông báo ---------- */
document.body.insertAdjacentHTML('beforeend', `<dialog class="a5d" id="a5dlg"><p id="a5q"></p><button class="a5b p" id="a5yes" type="button"></button><button class="a5b" id="a5no" type="button">Huỷ</button></dialog><div id="a5note" role="status" hidden></div>`);
let noteT = 0;
const busy = t => { clearTimeout(noteT); $('#a5note').hidden = !t; $('#a5note').textContent = t || ''; };
const note = t => { busy(t); noteT = setTimeout(() => busy(''), 3800); };
// Việc cần cử chỉ của người dùng (chia sẻ trên iPhone) phải chạy ngay trong lúc bấm nút, nên truyền vào qua `run`.
const ask = (q, yes, run) => new Promise(done => { const d = $('#a5dlg'); $('#a5q').textContent = q; $('#a5yes').textContent = yes; d.returnValue = ''; $('#a5yes').onclick = () => { run?.(); d.close('y'); }; $('#a5no').onclick = () => d.close(); d.onclose = () => done(d.returnValue === 'y'); d.showModal(); });

/* ---------- dữ liệu trong bộ nhớ ----------
   vb  : {id, loaiSo: 'den'|'di', so, loai, coQuan, trichYeu, ngay, ngayDen, soDen, nguoi, han, tinhTrang, ghiChu, files: [mã tài liệu], t}
   docs: {id, name, kind: 'scan'|'pdf'|'word', pages: [{w,h}], file (máy tính), thumb, created, sent, t}
   del : {mã: thời điểm xoá} để gộp dữ liệu không làm sống lại mục đã xoá */
let V = { vb: [], docs: [], del: {} };
const VBF = ['so', 'loai', 'coQuan', 'trichYeu', 'soDen', 'nguoi', 'ghiChu'], VBD = ['ngay', 'ngayDen', 'han'];
function cleanVb(r) {
  const o = { id: /^[0-9a-f-]{36}$/.test(r?.id) ? r.id : newId(), loaiSo: r?.loaiSo === 'di' ? 'di' : 'den', t: Number.isFinite(r?.t) ? Math.min(r.t, Date.now()) : Date.now() };
  VBF.forEach(k => o[k] = clean(r?.[k], k === 'trichYeu' || k === 'ghiChu' ? 2000 : 300)); VBD.forEach(k => o[k] = okDate(r?.[k]));
  o.tinhTrang = TINH_TRANG.includes(r?.tinhTrang) ? r.tinhTrang : TINH_TRANG[0]; o.files = (Array.isArray(r?.files) ? r.files : []).filter(x => /^[0-9a-f-]{36}$/.test(x)); return o;
}
function merge(a, b) { // giữ bản sửa sau cùng của từng mục
  const del = { ...a?.del }; for (const [k, t] of Object.entries(b?.del || {})) del[k] = Math.max(del[k] || 0, t);
  const both = k => { const m = new Map(); for (const x of [...(a?.[k] || []), ...(b?.[k] || [])]) { const o = m.get(x.id); if (!o || (x.t || 0) >= (o.t || 0)) m.set(x.id, x); } return [...m.values()].filter(x => !((del[x.id] || 0) >= (x.t || 0))); };
  return { vb: both('vb'), docs: both('docs'), del };
}
const docOf = id => V.docs.find(d => d.id === id), usedDocs = () => new Set(V.vb.flatMap(r => r.files));
const nextSoDen = () => { const y = isoDay().slice(0, 4); return String(1 + Math.max(0, ...V.vb.filter(r => r.loaiSo === 'den' && (r.ngayDen || '').startsWith(y)).map(r => parseInt(r.soDen, 10) || 0))); };
const lateState = r => { if (!r.han || r.tinhTrang === TINH_TRANG[2]) return 0; const n = Math.round((new Date(r.han) - new Date(isoDay())) / 864e5); return n < 0 ? 2 : n <= SAP_HAN_NGAY ? 1 : 0; };
const pdfOf = (sizes, blobs) => Promise.all(blobs.map(b => b.arrayBuffer ? b.arrayBuffer() : b)).then(a => makePdf(a.map((b, i) => ({ ...sizes[i], bytes: new Uint8Array(b) }))));
const fileSafe = t => clean(t, 90).replace(/[\\/:*?"<>|]+/g, '_').replace(/[. ]+$/, '') || 'van-ban';

/* ---------- nơi lưu ---------- */
const phoneStore = (() => {
  let db; const open = () => db ||= new Promise((ok, no) => { const q = indexedDB.open('so-ho-so-van-ban', 1); q.onupgradeneeded = () => { q.result.createObjectStore('kv'); q.result.createObjectStore('file'); }; q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
  const tx = async (s, m, f) => { const d = await open(); return new Promise((ok, no) => { const t = d.transaction(s, m), r = f(t.objectStore(s)); t.oncomplete = () => ok(r?.result); t.onerror = t.onabort = () => no(t.error); }); };
  return {
    ready: () => true,
    async load() { V = merge(null, await tx('kv', 'readonly', s => s.get('data'))); },
    save: () => tx('kv', 'readwrite', s => s.put(V, 'data')),
    putParts: (doc, blobs) => tx('file', 'readwrite', s => s.put(blobs, doc.id)),
    getParts: doc => tx('file', 'readonly', s => s.get(doc.id)).then(r => { if (!r) throw new Error('Không thấy file này trên iPhone.'); return r; }),
    async pdf(doc) { const p = await this.getParts(doc); return doc.kind === 'pdf' ? new Blob([p[0]], { type: 'application/pdf' }) : pdfOf(doc.pages, p); },
    drop: doc => tx('file', 'readwrite', s => s.delete(doc.id)),
    async wipe() { await tx('kv', 'readwrite', s => s.clear()); await tx('file', 'readwrite', s => s.clear()); V = { vb: [], docs: [], del: {} }; },
  };
})();
const FILE_DATA = 'van-ban-den-di.json', FILE_KEYS = 'khoa-ghep-iphone.json', FOLDER = 'VanBanDenDi';
const pcStore = (() => {
  let at = null, chain = Promise.resolve();
  const H = () => dir; // thư mục dữ liệu đang mở của Sổ hồ sơ
  const read = async name => { try { const t = await (await (await H().getFileHandle(name)).getFile()).text(); return t.trim() ? JSON.parse(t) : null; } catch (e) { if (e.name === 'NotFoundError') return null; if (e instanceof SyntaxError) throw new Error(`File ${name} bị hỏng. Đừng xoá, hãy lấy lại từ bản sao lưu.`); throw e; } };
  const place = async (rel, create) => { const seg = rel.split('/'), name = seg.pop(); let d = await H().getDirectoryHandle(FOLDER, { create }); for (const s of seg) d = await d.getDirectoryHandle(s, { create }); return [d, name]; };
  return {
    ready: () => !!H(),
    async load(force) { if (at === H() && !force) return; const d = await read(FILE_DATA); V = merge(null, d); at = H(); },
    save() { return chain = chain.catch(() => {}).then(async () => { V = merge(await read(FILE_DATA), V); const json = JSON.stringify({ version: 1, ...V }, null, 1); await writeFile(H(), FILE_DATA, json);
      // bản sao lưu mỗi ngày 1 file trong SaoLuu, cùng quy tắc tự dọn với Sổ hồ sơ (hàm bakPrune)
      try { const bd = await getDir('bak'); await writeFile(bd, `van-ban-${isoDay()}.json`, json); bakPrune(bd); } catch { /* sổ chính đã ghi xong, lỗi sao lưu không chặn việc lưu */ } }); },
    async keys() { let k = await read(FILE_KEYS); if (!k) { k = await KhoGui.newKeys(); await writeFile(H(), FILE_KEYS, JSON.stringify(k)); } return k; },
    async putFile(doc, blob, ext) { const y = isoDay().slice(0, 4), [d] = await place(y + '/x', true), base = fileSafe(doc.name); let name = base + ext, i = 2; for (;;) { try { await d.getFileHandle(name); name = `${base} (${i++})${ext}`; } catch (e) { if (e.name !== 'NotFoundError') throw e; break; } } await writeFile(d, name, blob); doc.file = y + '/' + name; },
    async file(doc) { const [d, n] = await place(doc.file, false); return (await d.getFileHandle(n)).getFile(); },
    async pdf(doc) { return this.file(doc); },
    async drop(doc) { const f = await this.file(doc).catch(() => null); if (!f) return; try { await writeFile(await getDir('trash'), f.name, f); } catch { /* không có thùng rác thì vẫn xoá */ } const [d, n] = await place(doc.file, false); await d.removeEntry(n); },
  };
})();
const st = PC ? pcStore : phoneStore;
const fail = e => { console.error(e); note(['NOT_ENC', 'WRONG_KEY', 'BAD_CONTENT'].includes(e?.code) || /^(File|Không|Chưa)/.test(e?.message || '') ? e.message : PC ? 'Không ghi được vào thư mục dữ liệu. Kiểm tra ổ đĩa và quyền truy cập rồi thử lại.' : 'Chưa lưu được, có thể iPhone sắp hết bộ nhớ.'); };
async function save() { try { await st.save(); return true; } catch (e) { fail(e); return false; } finally { badge(); } }

/* ---------- xem file: dùng lại khung xem PDF có sẵn của Sổ hồ sơ ---------- */
async function viewDoc(doc) {
  try {
    const b = await st.pdf(doc), name = doc.file?.split('/').pop() || fileSafe(doc.name) + '.pdf';
    if (doc.kind === 'word') return download(b, name);
    const f = new File([b], name, { type: 'application/pdf' });
    if (PC) { if (pv) URL.revokeObjectURL(pv.url); pv = { name, file: f, url: URL.createObjectURL(f) }; document.getElementById('pvTitle').textContent = name; document.getElementById('pvFrame').src = pv.url; document.getElementById('mov').classList.add('show'); document.getElementById('pdfModal').classList.add('show'); }
    else { pdfBlob = f; pdfName = name; if (pdfUrl) URL.revokeObjectURL(pdfUrl); pdfUrl = URL.createObjectURL(f); document.getElementById('pdfTitle').textContent = doc.name; document.getElementById('pdfFrame').src = pdfUrl; document.getElementById('pdfSheet').classList.add('show'); }
  } catch (e) { fail(e.name === 'NotFoundError' ? new Error('Không thấy file này trong thư mục VanBanDenDi. Có thể nó đã bị chuyển hoặc đổi tên.') : e); }
}

/* ---------- lớp phủ (form, xem tài liệu) ---------- */
function panel(title, body, foot, onClose) {
  const p = document.createElement('section'); p.className = 'a5p' + (PC ? ' pcp' : ''); p.setAttribute('role', 'dialog'); p.setAttribute('aria-label', title);
  p.innerHTML = `<header><button type="button" class="cl" aria-label="Đóng">${icon('x')}</button><h2></h2></header><div class="b">${body}</div>${foot ? `<footer>${foot}</footer>` : ''}`;
  p.querySelector('h2').textContent = title; p.close = () => { p.remove(); onClose?.(); }; p.querySelector('.cl').onclick = () => p.ask ? p.ask() : p.close(); document.body.append(p); p.querySelector('.cl').focus(); return p;
}
const closePanels = () => $$('.a5p').forEach(p => p.close());

/* ===================== PHẦN C. SỔ VĂN BẢN ===================== */
let view = '', tab = 'den', filt = '', q = '';
const root = document.createElement('section'); root.hidden = true;
const head = (title, sub, btn) => PC ? `<div class="page-h"><div><h1>${title}</h1><p>${sub}</p></div><div class="row">${btn}</div></div>` : `<h1 tabindex="-1">${title}</h1>`;
const tests = { '': () => true, han: r => lateState(r) > 0, ...Object.fromEntries(TINH_TRANG.map(t => [t, r => r.tinhTrang === t])) };
function drawVb() {
  root.innerHTML = head('Văn bản đến, đi', 'Dữ liệu nằm riêng trong van-ban-den-di.json, không lẫn với Sổ theo dõi hồ sơ', '<button class="btn" id="a5xls" type="button">Xuất Excel</button><button class="btn pri" id="a5new" type="button">＋ Thêm văn bản</button>')
    + `<div class="a5seg"><button type="button" data-tab="den" aria-pressed="${tab === 'den'}">Văn bản đến</button><button type="button" data-tab="di" aria-pressed="${tab === 'di'}">Văn bản đi</button></div>
    <input class="a5f" id="a5q1" type="search" placeholder="Tìm số, trích yếu, cơ quan…" aria-label="Tìm văn bản" autocomplete="off" style="max-width:560px"><div class="a5ch" id="a5flt"></div><div class="a5list" id="a5vl"></div>${PC ? '' : `<button class="a5b g" id="a5fab" type="button">${icon('plus')}Thêm</button>`}`;
  $('#a5q1').value = q; $('#a5q1').oninput = e => { q = e.target.value; listVb(); };
  root.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { tab = b.dataset.tab; filt = ''; drawVb(); });
  ($('#a5new') || $('#a5fab')).onclick = () => editVb(); if (PC) $('#a5xls').onclick = exportXls; listVb();
}
const rowsVb = () => { const w = fold(q).split(/\s+/).filter(Boolean); return V.vb.filter(r => r.loaiSo === tab && tests[filt](r) && (!w.length || (t => w.every(x => t.includes(x)))(fold([r.so, r.loai, r.trichYeu, r.coQuan, r.nguoi, r.ghiChu, r.soDen, dmy(r.ngay), dmy(r.ngayDen), ...r.files.map(id => docOf(id)?.name)].join(' '))))).sort((a, b) => (b.ngayDen || b.ngay || '').localeCompare(a.ngayDen || a.ngay || '') || b.t - a.t); };
function listVb() {
  const all = V.vb.filter(r => r.loaiSo === tab), rows = rowsVb(), n = k => all.filter(tests[k]).length;
  $('#a5flt').innerHTML = [['', 'Tất cả'], ['han', 'Sắp, quá hạn'], ...TINH_TRANG.map(t => [t, t])].filter(([k]) => !k || n(k) || filt === k).map(([k, l]) => `<button type="button" data-f="${k}" aria-pressed="${filt === k}">${l} ${n(k)}</button>`).join('');
  $('#a5flt').querySelectorAll('button').forEach(b => b.onclick = () => { filt = b.dataset.f; listVb(); });
  $('#a5vl').innerHTML = rows.map(r => { const l = lateState(r); return `<article class="a5c" data-id="${r.id}"><h3>${esc([r.loai, r.so].filter(Boolean).join(' ') || 'Chưa có số')}</h3><p>${esc(r.trichYeu || 'Chưa có trích yếu')}</p><small>${esc([r.coQuan, dmy(r.ngay), r.soDen && 'Số đến ' + r.soDen, r.nguoi].filter(Boolean).join(', '))}</small>
      <div class="a5row"><select class="a5pl t${TINH_TRANG.indexOf(r.tinhTrang)}" aria-label="Tình trạng">${TINH_TRANG.map(t => `<option${t === r.tinhTrang ? ' selected' : ''}>${t}</option>`).join('')}</select>${r.han ? `<span class="a5pl${l ? ' late' : ''}">${l === 2 ? 'Quá hạn' : 'Hạn'} ${dmy(r.han)}</span>` : ''}${r.files.map(id => docOf(id)).filter(Boolean).map(d => `<button type="button" class="a5pl file" data-doc="${d.id}">${d.kind === 'word' ? 'Word' : 'PDF'}</button>`).join('')}<button type="button" class="a5b" data-edit style="min-height:36px;margin-left:auto">Sửa</button></div></article>`; }).join('')
    || `<div class="a5empty">${all.length ? '<b>Không có văn bản khớp</b>Bỏ bớt từ khoá hoặc bộ lọc.' : `<b>Chưa có văn bản ${tab === 'den' ? 'đến' : 'đi'}</b>${PC ? 'Bấm “Thêm văn bản”, hoặc vào “Nạp file” để đưa bản quét, PDF, Word vào sổ.' : 'Bấm “Thêm”, hoặc quét rồi chọn “Vào sổ văn bản”.'}`}</div>`;
  $$('#a5vl .a5c').forEach(c => { const r = V.vb.find(x => x.id === c.dataset.id); c.querySelector('select').onchange = async e => { r.tinhTrang = e.target.value; r.t = Date.now(); await save(); listVb(); }; c.querySelector('[data-edit]').onclick = () => editVb(r); c.querySelectorAll('[data-doc]').forEach(b => b.onclick = () => viewDoc(docOf(b.dataset.doc))); });
}
function exportXls() {
  const rows = rowsVb(); if (!rows.length) return note('Không có văn bản để xuất.');
  const cols = [['STT', 6, 'n'], ['Số đến', 9, 's'], ['Ngày đến', 12, 'd'], ['Số, ký hiệu', 20, 's'], ['Ngày ban hành', 13, 'd'], ['Loại', 14, 's'], [tab === 'den' ? 'Cơ quan ban hành' : 'Nơi nhận', 30, 's'], ['Trích yếu', 60, 's'], ['Người xử lý', 20, 's'], ['Hạn xử lý', 12, 'd'], ['Tình trạng', 14, 's'], ['Ghi chú', 30, 's']].map(([h, w, t]) => ({ h, w, t }));
  download(buildXlsx(tab === 'den' ? 'Van ban den' : 'Van ban di', cols, rows.map((r, i) => [i + 1, r.soDen, r.ngayDen, r.so, r.ngay, r.loai, r.coQuan, r.trichYeu, r.nguoi, r.han, r.tinhTrang, r.ghiChu])), `van-ban-${tab === 'den' ? 'den' : 'di'}-${isoDay()}.xlsx`);
}

/* ---------- form văn bản ---------- */
function editVb(rec, preset = {}) {
  const isNew = !rec, r = rec ? { ...rec, files: rec.files.slice() } : cleanVb({ loaiSo: tab, ngayDen: tab === 'den' ? isoDay() : '', soDen: tab === 'den' ? nextSoDen() : '', ...preset }); let dirty = isNew && !!preset.files;
  const F = (k, l, type = 'text', cls = '') => `<div class="${cls}"><label class="a5l" for="a5-${k}">${l}</label>${type === 'area' ? `<textarea class="a5f" id="a5-${k}" rows="3"></textarea>` : `<input class="a5f" id="a5-${k}" type="${type}" autocomplete="off">`}</div>`;
  const p = panel(isNew ? 'Thêm văn bản' : 'Sửa văn bản', `<div class="a5seg"><button type="button" data-ls="den">Đến</button><button type="button" data-ls="di">Đi</button></div>
    <div id="a5files"></div>
    <details id="a5rd"${isNew ? ' open' : ''}><summary style="cursor:pointer;padding:8px 0;font-weight:600">Tự điền từ nội dung văn bản</summary><textarea class="a5f" id="a5txt" rows="4" aria-label="Nội dung văn bản" placeholder="${PC ? 'Dán chữ của văn bản vào đây (Ctrl + V)' : 'Nhấn giữ chữ trong ảnh để sao chép, rồi dán vào đây'}"></textarea><div class="a5row"><button type="button" class="a5b" id="a5fill">Tách thông tin</button>${PC ? '<button type="button" class="a5b" id="a5ocr">Đọc chữ từ ảnh quét</button>' : ''}</div><p class="a5s" id="a5hint" role="status"></p></details>
    <div class="a5two">${F('so', 'Số, ký hiệu')}${F('loai', 'Loại văn bản')}${F('trichYeu', 'Trích yếu', 'area', 'full')}${F('coQuan', '', 'text', 'full')}${F('ngay', 'Ngày ban hành', 'date')}${F('han', 'Hạn xử lý', 'date')}${F('ngayDen', 'Ngày đến', 'date', 'den5')}${F('soDen', 'Số đến', 'text', 'den5')}${F('nguoi', 'Người xử lý')}<div><label class="a5l" for="a5-tinhTrang">Tình trạng</label><select class="a5f" id="a5-tinhTrang">${TINH_TRANG.map(t => `<option>${t}</option>`).join('')}</select></div>${F('ghiChu', 'Ghi chú', 'area', 'full')}</div>
    <datalist id="a5dl">${KhoDoc.TYPES.map(t => `<option value="${t}">`).join('')}</datalist>${isNew ? '' : '<button type="button" class="a5b r" id="a5del" style="margin-top:18px">Xoá khỏi sổ</button>'}`, '<button type="button" class="a5b p" id="a5save">Lưu</button>');
  const el = k => p.querySelector('#a5-' + k), keys = [...VBF, ...VBD, 'tinhTrang']; el('loai').setAttribute('list', 'a5dl');
  keys.forEach(k => { el(k).value = r[k] || ''; el(k).addEventListener('input', () => dirty = true); }); if (!r.tinhTrang) el('tinhTrang').value = TINH_TRANG[0];
  const side = () => { p.querySelectorAll('[data-ls]').forEach(b => b.setAttribute('aria-pressed', b.dataset.ls === r.loaiSo)); p.querySelectorAll('.den5').forEach(x => x.hidden = r.loaiSo !== 'den'); p.querySelector('[for=a5-coQuan]').textContent = r.loaiSo === 'den' ? 'Cơ quan ban hành' : 'Nơi nhận'; };
  p.querySelectorAll('[data-ls]').forEach(b => b.onclick = () => { r.loaiSo = b.dataset.ls; dirty = true; side(); }); side();
  const files = () => { p.querySelector('#a5files').innerHTML = `<div class="a5row">${r.files.map(id => docOf(id)).filter(Boolean).map(d => `<span class="a5pl file"><button type="button" data-v="${d.id}" style="border:0;background:none;padding:4px 0;cursor:pointer">${esc(d.name)}</button><button type="button" data-x="${d.id}" aria-label="Bỏ file ${esc(d.name)}" style="border:0;background:none;padding:4px;cursor:pointer">✕</button></span>`).join('')}<button type="button" class="a5b" id="a5att">Gắn file</button></div>`;
    p.querySelectorAll('[data-v]').forEach(b => b.onclick = () => viewDoc(docOf(b.dataset.v))); p.querySelectorAll('[data-x]').forEach(b => b.onclick = () => { r.files = r.files.filter(x => x !== b.dataset.x); dirty = true; files(); }); p.querySelector('#a5att').onclick = () => pickDocs(ids => { r.files = [...new Set([...r.files, ...ids])]; dirty = true; files(); }); };
  files();
  const fill = text => { // chỉ điền ô còn trống, không đè lên chữ đã nhập
    const o = KhoDoc.parse(text, 'van-ban'), v = l => o.fields.find(f => f.label === l), put = (k, f, conv = x => x) => { if (f && !el(k).value) { const x = conv(f.value); if (x) { el(k).value = x; n++; if (!f.sure) doubt.push(p.querySelector(`[for=a5-${k}]`).textContent); } } }; let n = 0; const doubt = [];
    put('so', v('Số, ký hiệu')); put('loai', v('Loại văn bản')); put('trichYeu', v('Trích yếu')); put('coQuan', v(r.loaiSo === 'den' ? 'Cơ quan ban hành' : 'Kính gửi')); put('ngay', v('Ngày ban hành'), toIso); put('han', v('Thời hạn nêu trong văn bản'), toIso);
    if (n) dirty = true; p.querySelector('#a5hint').textContent = n ? `Đã điền ${n} ô.${doubt.length ? ` Xem lại: ${doubt.join(', ')}.` : ''} Đối chiếu với bản gốc trước khi lưu.` : 'Chưa tách được thông tin mới. Các ô đã có chữ thì app không ghi đè.'; };
  p.querySelector('#a5fill').onclick = () => { const t = p.querySelector('#a5txt').value; t.trim() ? fill(t) : p.querySelector('#a5hint').textContent = 'Chưa có chữ để tách.'; };
  p.querySelector('#a5txt').onpaste = () => setTimeout(() => p.isConnected && fill(p.querySelector('#a5txt').value));
  if (preset.text) { p.querySelector('#a5txt').value = preset.text; fill(preset.text); }
  if (PC) p.querySelector('#a5ocr').onclick = async e => {
    const b = e.currentTarget, h = p.querySelector('#a5hint'), docs = r.files.map(id => docOf(id)).filter(d => d && d.kind !== 'word'); if (!docs.length) return h.textContent = 'Gắn bản quét hoặc PDF trước đã.'; b.disabled = true;
    try { h.textContent = 'Đang mở ảnh…'; const jpg = pdfJpegs(new Uint8Array(await (await st.pdf(docs[0])).arrayBuffer())); if (!jpg.length) { h.textContent = 'PDF này không có ảnh quét. Mở PDF, bấm Ctrl + A, Ctrl + C rồi dán chữ vào ô trên.'; return; }
      h.textContent = 'Đang chuẩn bị bộ đọc chữ. Lần đầu cần mạng, khoảng 10–30 giây…'; const w = await getOcr(m => { if (m.progress) h.textContent = `Đang đọc chữ… ${Math.round(m.progress * 100)}%`; });
      const t = (await w.recognize(new Blob([jpg[0]], { type: 'image/jpeg' }))).data.text; if (!p.isConnected) return; p.querySelector('#a5txt').value = t; fill(t);
    } catch { h.textContent = 'Chưa đọc được chữ. Kiểm tra mạng rồi thử lại, hoặc nhập tay.'; } finally { b.disabled = false; } };
  p.querySelector('#a5save').onclick = async e => {
    keys.forEach(k => r[k] = el(k).value.trim()); if (!r.so && !r.trichYeu) return note('Nhập ít nhất số, ký hiệu hoặc trích yếu.'); if (r.loaiSo === 'di') r.ngayDen = r.soDen = '';
    const same = r.so && V.vb.find(x => x.id !== r.id && x.loaiSo === r.loaiSo && fold(x.so) === fold(r.so) && fold(x.coQuan) === fold(r.coQuan)); if (same && !await ask(`Đã có văn bản số ${r.so} của cùng cơ quan trong sổ. Vẫn lưu thêm?`, 'Vẫn lưu')) return;
    const b = e.target; b.disabled = true; const o = cleanVb({ ...r, t: Date.now() }), old = V.vb; V = { ...V, vb: [...V.vb.filter(x => x.id !== o.id), o] }; if (!await save()) { V.vb = old; b.disabled = false; return; } tab = o.loaiSo; dirty = false; p.close(); note('Đã lưu vào sổ.'); go('vb'); };
  if (!isNew) p.querySelector('#a5del').onclick = async () => { if (!await ask('Xoá văn bản này khỏi sổ? File đính kèm vẫn được giữ lại.', 'Xoá')) return; V.del[r.id] = Date.now(); V.vb = V.vb.filter(x => x.id !== r.id); await save(); p.close(); go('vb'); };
  p.ask = async () => { if (!dirty || await ask('Đóng mà không lưu?', 'Đóng, không lưu')) p.close(); };
}
function pdfJpegs(u8) { // lấy ảnh JPEG nằm trong PDF bản quét
  const s = new TextDecoder('latin1').decode(u8), out = [], re = /\/DCTDecode/g; let m;
  while ((m = re.exec(s)) && out.length < 40) { const a = s.indexOf('stream', m.index), e = a < 0 ? -1 : s.indexOf('endstream', a + 6); if (e < 0) break; let b = a + 6; if (u8[b] === 13) b++; if (u8[b] === 10) b++; if (u8[b] === 0xFF && u8[b + 1] === 0xD8) out.push(u8.slice(b, e)); re.lastIndex = e; } return out;
}

/* ===================== PHẦN D. TÀI LIỆU ===================== */
const docLine = d => d.kind === 'word' ? 'Word' : d.kind === 'pdf' ? 'PDF' : `${d.pages.length} trang`;
const docCard = (d, box) => `<${box ? 'label' : 'button type="button"'} class="a5c a5doc" data-id="${d.id}">${box ? '<input type="checkbox">' : ''}<span class="a5th" ${/^data:image\/jpeg;base64,[\w+/=]+$/.test(d.thumb || '') ? `style="background-image:url(${d.thumb})"` : ''}>${d.thumb ? '' : docLine(d)}</span><span><h3>${esc(d.name)}</h3><small>${docLine(d)}, ${dmy(d.created)}${PHONE ? (d.sent ? ', đã gửi' : ', chưa gửi') : ''}${usedDocs().has(d.id) ? ', đã vào sổ' : ''}</small></span></${box ? 'label' : 'button'}>`;
const fileInput = (accept, take) => { const i = document.createElement('input'); i.type = 'file'; i.accept = accept; i.multiple = true; i.onchange = () => take([...i.files]); i.click(); };
function pickDocs(done) {
  const list = V.docs.slice().sort((a, b) => b.created.localeCompare(a.created)), p = panel('Gắn file', `<button type="button" class="a5b w" id="a5pf">${PC ? 'Chọn file từ máy' : 'Chọn PDF hoặc ảnh từ iPhone'}</button><div class="a5list" style="margin-top:12px">${list.map(d => docCard(d, true)).join('') || '<div class="a5empty">Chưa có tài liệu nào.</div>'}</div>`, '<button type="button" class="a5b p" id="a5pk">Gắn</button>');
  p.querySelector('#a5pf').onclick = () => fileInput('application/pdf,image/*' + (PC ? ',.docx' : ''), async f => { const ids = []; for (const x of f) { const d = await addFile(x).catch(e => (fail(e), null)); if (d) ids.push(d.id); } if (ids.length) { p.close(); done(ids); } });
  p.querySelector('#a5pk').onclick = () => { const ids = [...p.querySelectorAll('.a5doc')].filter(c => c.querySelector('input').checked).map(c => c.dataset.id); if (!ids.length) return note('Chưa chọn file nào.'); p.close(); done(ids); };
}
async function thumbOf(blob) { const im = await createImageBitmap(blob), k = 150 / Math.max(im.width, im.height), c = canvasOf(im, Math.max(1, Math.round(im.width * k)), Math.max(1, Math.round(im.height * k))); im.close(); const s = c.toDataURL('image/jpeg', .6); free(c); return s; }
async function addFile(f) { // ảnh, PDF, Word có sẵn
  const word = /\.docx$/i.test(f.name), isPdf = f.type === 'application/pdf' || /\.pdf$/i.test(f.name); if (f.size > 2e8) throw new Error('File quá lớn, tối đa 200 MB.');
  const now = new Date().toISOString(), doc = { id: newId(), name: clean(f.name.replace(/\.\w+$/, ''), 150) || 'Tài liệu', kind: word ? 'word' : isPdf ? 'pdf' : 'scan', pages: [], created: now, t: Date.now() };
  if (isPdf || word) { if (isPdf && new TextDecoder('latin1').decode(await f.slice(0, 1024).arrayBuffer()).indexOf('%PDF-') < 0) throw new Error(`File ${f.name} không phải PDF.`); if (word && !PC) throw new Error('File Word thì nạp trên máy tính.'); if (PC) await st.putFile(doc, f, word ? '.docx' : '.pdf'); else await st.putParts(doc, [new Blob([f], { type: 'application/pdf' })]); }
  else { let im; try { im = await createImageBitmap(f); } catch { throw new Error(`Không mở được ${f.name}. App nhận ảnh JPG, PNG, WebP${PC ? ', PDF và Word .docx' : ' và PDF'}.`); } const keep = pages, base = cur; pages = []; try { await addPage(im, im.width, im.height); im.close(); const o = pages[0]; doc.pages = [{ w: o.out.w, h: o.out.h }]; doc.thumb = await thumbOf(o.out.blob); if (PC) await st.putFile(doc, await pdfOf(doc.pages, [o.out.blob]), '.pdf'); else await st.putParts(doc, [o.out.blob]); if (PC) { doc.kind = 'pdf'; doc.pages = []; } URL.revokeObjectURL(o.url); } finally { pages = keep; cur = base; } }
  V.docs.push(doc); await st.save(); return doc;
}
function drawTl() {
  const list = V.docs.slice().sort((a, b) => b.created.localeCompare(a.created)), w = fold(q).split(/\s+/).filter(Boolean), rows = list.filter(d => w.every(x => fold(d.name + ' ' + dmy(d.created)).includes(x)));
  if (!$('#a5q2')) { root.innerHTML = head('Tài liệu') + `<input class="a5f" id="a5q2" type="search" placeholder="Tìm theo tên, ngày…" aria-label="Tìm tài liệu" autocomplete="off"><div class="a5row" style="margin-bottom:12px"><button class="a5b" id="a5add" type="button">Thêm PDF, ảnh</button><button class="a5b" id="a5sendall" type="button">${icon('send')}Gửi</button></div><div class="a5list" id="a5dl2"></div><button class="a5b g" id="a5fab" type="button">${icon('cam')}Quét</button>`;
    $('#a5q2').value = q; $('#a5q2').oninput = e => { q = e.target.value; drawTl(); }; $('#a5fab').onclick = () => newScan(); $('#a5sendall').onclick = sendPick;
    $('#a5add').onclick = () => fileInput('application/pdf,image/*', async f => { busy('Đang thêm…'); let n = 0; for (const x of f) try { await addFile(x); n++; } catch (e) { fail(e); await new Promise(r => setTimeout(r, 1500)); } if (n) note(`Đã thêm ${n} tài liệu.`); badge(); drawTl(); }); }
  $('#a5dl2').innerHTML = rows.map(d => docCard(d)).join('') || `<div class="a5empty">${list.length ? '<b>Không có tài liệu khớp</b>' : '<b>Chưa có tài liệu</b>Bấm “Quét” để chụp giấy tờ, hoặc thêm PDF có sẵn.'}</div>`;
  $$('#a5dl2 .a5doc').forEach(b => b.onclick = () => openDoc(docOf(b.dataset.id)));
}

/* ---------- xem một tài liệu trên iPhone ---------- */
async function openDoc(doc) {
  let parts; try { parts = await st.getParts(doc); } catch (e) { return fail(e); }
  closePanels(); const urls = doc.kind === 'scan' ? parts.map(b => URL.createObjectURL(b)) : [], mine = cur && cur.id === doc.id;
  const p = panel(doc.name, `<div class="a5row" style="margin:0 0 14px"><button type="button" class="a5b p" data-a="share">Chia sẻ PDF</button><button type="button" class="a5b g" data-a="send">${icon('send')}Gửi máy tính</button><button type="button" class="a5b" data-a="vb">Vào sổ văn bản</button><button type="button" class="a5b" data-a="name">Đổi tên</button>${doc.kind === 'scan' ? '<button type="button" class="a5b" data-a="more">Quét thêm trang</button>' : '<button type="button" class="a5b" data-a="view">Mở PDF</button>'}<button type="button" class="a5b r" data-a="del">Xoá</button></div>
    ${urls.map((u, i) => `<div class="a5pg"><img alt="Trang ${i + 1}" src="${u}">${mine && i >= base ? `<button type="button" class="a5b" data-p="${i - base}">Chỉnh trang</button>` : ''}</div>`).join('')}`, '', () => urls.forEach(URL.revokeObjectURL));
  let ready = null; st.pdf(doc).then(b => ready = new File([b], fileSafe(doc.name) + '.pdf', { type: 'application/pdf' })).catch(() => {});
  const act = { view: () => viewDoc(doc), send: () => sendItems([doc.id]), more: () => { startOn(doc); }, vb: () => { const r = V.vb.find(x => x.files.includes(doc.id)); p.close(); r ? editVb(r) : (tab = 'den', editVb(null, { files: [doc.id] })); },
    share: () => { if (!ready) return note('Đang tạo PDF, chờ một chút rồi bấm lại.'); ask('PDF gửi đi không được mã hoá. Ai nhận được đều đọc được nội dung.', 'Vẫn chia sẻ', () => shareFile(ready)); },
    name: () => { const n = panel('Đổi tên', '<label class="a5l" for="a5nm">Tên tài liệu</label><input class="a5f" id="a5nm" maxlength="150">', '<button type="button" class="a5b p">Lưu</button>'), i = n.querySelector('input'); i.value = doc.name; i.focus(); n.querySelector('footer button').onclick = async () => { const v = clean(i.value, 150); if (!v) return note('Nhập tên tài liệu.'); doc.name = v; doc.t = Date.now(); await save(); n.close(); go(view); openDoc(doc); }; },
    del: async () => { const used = usedDocs().has(doc.id); if (!await ask(`Xoá “${doc.name}” khỏi iPhone?${doc.sent ? '' : ' Tài liệu này CHƯA gửi sang máy tính.'}${used ? ' Nó đang gắn với một văn bản trong sổ.' : ''}`, 'Xoá')) return; await delDoc(doc); p.close(); go(view); } };
  p.querySelectorAll('[data-a]').forEach(b => b.onclick = act[b.dataset.a]); p.querySelectorAll('[data-p]').forEach(b => b.onclick = () => openEdit(+b.dataset.p));
}
async function delDoc(doc) { V.del[doc.id] = Date.now(); V.docs = V.docs.filter(x => x.id !== doc.id); V.vb.forEach(r => { if (r.files.includes(doc.id)) { r.files = r.files.filter(x => x !== doc.id); r.t = Date.now(); } }); if (cur?.id === doc.id) { cur = null; pages = []; } if (await save()) await st.drop(doc).catch(() => {}); }
function shareFile(f) {
  let can = false; try { can = !!navigator.canShare?.({ files: [f] }); } catch { /* không hỗ trợ */ }
  if (can) return navigator.share({ files: [f] }).then(() => true, e => { if (e.name === 'AbortError') return false; saveFile(f); return true; });
  saveFile(f); return Promise.resolve(true);
}
const saveFile = f => { const a = document.createElement('a'); a.href = URL.createObjectURL(f); a.download = f.name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); };

/* ---------- gửi sang máy tính ---------- */
function sendPick() {
  const list = V.docs.slice().sort((a, b) => !!a.sent - !!b.sent || b.created.localeCompare(a.created)); if (!list.length && !V.vb.length) return note('Chưa có gì để gửi.');
  const p = panel('Gửi sang máy tính', `<p class="a5s" style="margin:0 0 12px">Văn bản trong sổ được gửi kèm. File gửi đi đã mã hoá, chỉ máy tính đã ghép mới mở được.</p><div class="a5list">${list.map(d => docCard(d, true)).join('')}</div>`, '<button type="button" class="a5b g" id="a5go">Mã hoá và gửi</button>');
  p.querySelectorAll('.a5doc').forEach(c => c.querySelector('input').checked = !docOf(c.dataset.id).sent); p.querySelector('#a5go').onclick = () => { const ids = [...p.querySelectorAll('.a5doc')].filter(c => c.querySelector('input').checked).map(c => c.dataset.id); sendItems(ids, true).then(ok => ok && p.close()); };
}
async function sendItems(ids, withAll) {
  const pub = ls.get('pub'); if (!pub) { note('Chưa ghép với máy tính.'); closePanels(); go('gui'); return false; }
  busy('Đang mã hoá…'); let f;
  try {
    const items = [], parts = []; for (const id of ids) { const d = docOf(id), bl = await st.getParts(d); items.push({ type: 'doc', id, name: d.name, kind: d.kind, pages: d.pages, created: d.created, n: bl.length }); for (const b of bl) parts.push(new Uint8Array(await b.arrayBuffer())); }
    const recs = withAll ? V.vb : V.vb.filter(r => r.files.some(x => ids.includes(x))); recs.forEach(rec => items.push({ type: 'vb', rec })); if (!items.length) { note('Chưa chọn gì để gửi.'); return false; }
    const n = new Date(); f = new File([await KhoGui.pack(pub, { kind: 'goi', items }, parts)], `VB-${isoDay(n).replace(/-/g, '')}-${two(n.getHours())}${two(n.getMinutes())}${two(n.getSeconds())}.enc`, { type: 'application/octet-stream' });
  } catch (e) { fail(e); return false; }
  busy(''); let sent; const ok = await ask(`Đã mã hoá xong ${ids.length} tài liệu, ${(f.size / 1048576).toLocaleString('vi-VN', { maximumFractionDigits: 1 })} MB. Trong Zalo, gửi dưới dạng tệp.`, 'Gửi', () => sent = shareFile(f)); if (!ok || !await sent) return false;
  ids.forEach(id => { const d = docOf(id); if (d) { d.sent = new Date().toISOString(); d.t = Date.now(); } }); await save(); if (view === 'tl') drawTl(); return true;
}

/* ===================== PHẦN E. QUÉT ===================== */
const MAX_SOURCE = 3840, MAX_PAGE = 2600, MAX_PAGES = 40;
let pages = [], cur = null, base = 0, screen = 'home'; // cur: tài liệu đang quét; base: số trang đã có từ trước
const defBright = () => Math.max(-50, Math.min(50, +ls.get('bright') || 0)), blobUrl = b => URL.createObjectURL(b);
document.body.insertAdjacentHTML('beforeend', `<section class="a5q" id="a5camera" hidden><video id="a5cam" playsinline muted autoplay></video><canvas id="a5ov"></canvas><p id="a5cam-hint" role="status"></p>
  <button id="a5cam-close" type="button" aria-label="Đóng camera">${icon('x')}</button>
  <div class="bar5"><button id="a5cam-thumb" type="button" aria-label="Xem trang vừa chụp" disabled><b id="a5cam-n">0</b></button><button id="a5shot" type="button" aria-label="Chụp" disabled></button><button id="a5cam-done" type="button">Xong</button></div></section>

<section class="a5q" id="a5edit" hidden><div class="t5"><h2 id="a5e-title"></h2><button class="a5b p" id="a5e-ok" type="button">Xong</button></div><div class="a5stage"><canvas id="a5ed"></canvas></div>
  <div class="a5seg" style="margin:0;max-width:none"><button data-mode="auto" type="button">Tự động</button><button data-mode="bw" type="button">Đen trắng</button><button data-mode="color" type="button">Màu gốc</button></div>
  <label><span class="a5s">Độ sáng</span><input id="a5e-br" type="range" min="-50" max="50" step="5"></label>
  <div class="a5tools"><button id="a5e-crop" type="button" aria-pressed="false">${icon('crop')}Chỉnh viền</button><button id="a5e-rot" type="button">${icon('rot')}Xoay</button><button id="a5e-left" type="button">${icon('left')}Lên trước</button><button id="a5e-right" type="button">${icon('right')}Ra sau</button><button id="a5e-del" type="button">${icon('bin')}Xoá</button></div></section>`);
const show = s => { if (screen === 'camera' && s !== 'camera') stopCam(); screen = s; $('#a5camera').hidden = s !== 'camera'; $('#a5edit').hidden = s !== 'edit'; };
const newScan = () => startOn(null);
function startOn(doc) { pages.forEach(p => URL.revokeObjectURL(p.url)); pages = []; cur = doc; base = doc ? doc.pages.length : 0; closePanels(); drawThumb(); show('camera'); startCam(); }
let storing = Promise.resolve();
function store() { // tự lưu sau mỗi trang, nên đóng app giữa chừng không mất
  return storing = storing.catch(() => {}).then(async () => {
    if (!cur && !pages.length) return; const last = pages[pages.length - 1]?.at || new Date();
    if (!cur) { cur = { id: newId(), name: `Bản quét ${two(last.getHours())}:${two(last.getMinutes())} ${dmy(isoDay(last))}`, kind: 'scan', pages: [], created: last.toISOString(), t: 0 }; V.docs.push(cur); base = 0; }
    const old = base ? (await st.getParts(cur)).slice(0, base) : [], blobs = [...old, ...pages.map(p => p.out.blob)];
    if (!blobs.length) { await delDoc(cur); return; }
    await st.putParts(cur, blobs); cur.pages = [...cur.pages.slice(0, base), ...pages.map(p => ({ w: p.out.w, h: p.out.h }))]; cur.thumb = await thumbOf(blobs[0]); cur.t = Date.now(); cur.sent = ''; await st.save(); badge();
  });
}
async function goHome() { show('home'); busy('Đang lưu…'); try { await store(); busy(''); } catch (e) { fail(e); return; } go('tl'); if (cur) openDoc(cur); }
  const toBlob = (c, q) => new Promise((ok, no) => c.toBlob(b => b ? ok(b) : no(new Error('Hết bộ nhớ')), 'image/jpeg', q));
  function canvasOf(src, w, h) { const c = document.createElement('canvas'); c.width = w; c.height = h; c.getContext('2d', { willReadFrequently: true }).drawImage(src, 0, 0, w, h); return c; }
  const free = c => { c.width = c.height = 0; }; // Safari chỉ trả lại bộ nhớ canvas khi thu về 0
  const pause = () => new Promise(r => setTimeout(r, 20)); // cho màn hình kịp vẽ

  function findQuad(c) { const k = Math.min(1, 320 / Math.max(c.width, c.height)), s = canvasOf(c, Math.round(c.width * k), Math.round(c.height * k)), q = KhoAnh.detectQuad(s.getContext('2d').getImageData(0, 0, s.width, s.height)); free(s); if (!q) return null;
    return q.map(([x, y]) => [Math.min(c.width, x / k), Math.min(c.height, y / k)]); }
  function refine(c, q) { // dò lại mép ở ảnh lớn hơn, rồi thu vào rất ít để không dính mép bàn
    const k = Math.min(1, 1000 / Math.max(c.width, c.height)), s = canvasOf(c, Math.round(c.width * k), Math.round(c.height * k)), r = KhoAnh.refineQuad(s.getContext('2d').getImageData(0, 0, s.width, s.height), q.map(([x, y]) => [x * k, y * k])); free(s);
    const cx = r.reduce((a, p) => a + p[0], 0) / 4, cy = r.reduce((a, p) => a + p[1], 0) / 4, IN = .995; return r.map(([x, y]) => [Math.max(0, Math.min(c.width, (cx + (x - cx) * IN) / k)), Math.max(0, Math.min(c.height, (cy + (y - cy) * IN) / k))]);
  }
  function flatten(im, p) { // làm phẳng, rồi xoay lại nếu dòng chữ còn nghiêng. Đã có viền giấy thì chỉ tin dòng chữ khi lệch ít.
    const t = KhoAnh.skew(KhoAnh.warp(im, p.quad, 900, { a4: true })), tilt = Math.abs(t) <= (p.framed ? 3 : 8.5) && Math.abs(t) >= .3 ? t : 0; return KhoAnh.warp(im, p.quad, MAX_PAGE, { a4: true, tilt });
  }
  const fullQuad = (w, h) => [[0, 0], [w, 0], [w, h], [0, h]];
  function finish(im, p) { // làm sáng + xoay, trả về canvas
    const e = KhoAnh.enhance(im, p.mode, p.bright), c = document.createElement('canvas'); c.width = e.width; c.height = e.height; c.getContext('2d').putImageData(new ImageData(e.data, e.width, e.height), 0, 0); if (!p.rot) return c;
    const r = document.createElement('canvas'), odd = p.rot % 2; r.width = odd ? c.height : c.width; r.height = odd ? c.width : c.height; const g = r.getContext('2d'); g.translate(r.width / 2, r.height / 2); g.rotate(p.rot * Math.PI / 2); g.drawImage(c, -c.width / 2, -c.height / 2); free(c); return r;
  }
  async function setOut(p, c) { const blob = await toBlob(c, p.mode === 'bw' ? .75 : .84); if (p.url) URL.revokeObjectURL(p.url); p.out = { blob, w: c.width, h: c.height }; p.url = blobUrl(blob); free(c); }
  async function addPage(source, w, h, hint) { // hint: viền vừa thấy trên camera, dùng khi ảnh chụp không tìm lại được
    if (pages.length >= MAX_PAGES) { note(`Mỗi tài liệu tối đa ${MAX_PAGES} trang.`); return false; }
    const k = Math.min(1, MAX_SOURCE / Math.max(w, h)), c = canvasOf(source, Math.round(w * k), Math.round(h * k)), seen = findQuad(c) || (hint && hint.map(([x, y]) => [x * k, y * k])), found = seen && refine(c, seen);
    const p = { w: c.width, h: c.height, quad: found || fullQuad(c.width, c.height), framed: !!found, rot: 0, mode: 'auto', bright: defBright(), at: new Date() };
    const flat = flatten(c.getContext('2d').getImageData(0, 0, c.width, c.height), p); p.warns = KhoAnh.quality(flat); p.src = await toBlob(c, .92); free(c);
    await setOut(p, finish(flat, p)); pages.push(p); if (screen === 'camera') store().catch(fail); return true;
  }
  // ================= CAMERA =================
  let stream = null, lastSeen = null, liveTimer = 0, liveQuad = null, camRun = 0;
  function drawThumb(url) { const b = $('#a5cam-thumb'), last = pages[pages.length - 1]; b.querySelector('img')?.remove(); const src = url || last?.url; if (src) { const i = new Image(); i.alt = ''; i.src = src; b.prepend(i); } $('#a5cam-n').textContent = pages.length; b.disabled = !pages.length; }
  $('#a5cam-thumb').onclick = () => { if (pages.length && !$('#a5shot').disabled) openEdit(pages.length - 1); };
  async function startCam() {
    const run = ++camRun, v = $('#a5cam'); $('#a5shot').disabled = true; $('#a5cam-hint').textContent = 'Đang mở camera…';
    try {
      const s = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: { ideal: 'environment' }, width: { ideal: 3840 }, height: { ideal: 2160 } } });
      if (run !== camRun || screen !== 'camera') return s.getTracks().forEach(t => t.stop());
      stream = s; v.srcObject = s; await v.play(); if (run !== camRun) return; $('#a5shot').disabled = false; live();
    } catch { if (run === camRun) $('#a5cam-hint').textContent = 'Không mở được camera. Cho phép camera trong Cài đặt của iPhone, hoặc đóng lại và dùng “Thêm PDF, ảnh” trong Tài liệu.'; }
  }
  function stopCam() { camRun++; clearTimeout(liveTimer); stream?.getTracks().forEach(t => t.stop()); stream = null; $('#a5cam').srcObject = null; liveQuad = null; }
  function live() {
    const v = $('#a5cam'), ov = $('#a5ov'); if (!stream) return;
    if (v.videoWidth) { const k = 240 / Math.max(v.videoWidth, v.videoHeight), c = canvasOf(v, Math.round(v.videoWidth * k), Math.round(v.videoHeight * k)); liveQuad = findQuad(c); if (liveQuad) lastSeen = { at: Date.now(), quad: liveQuad.map(([x, y]) => [x / k, y / k]) }; free(c);
      ov.width = v.videoWidth / 2; ov.height = v.videoHeight / 2; const g = ov.getContext('2d'); if (liveQuad) { g.beginPath(); liveQuad.forEach(([x, y], i) => g[i ? 'lineTo' : 'moveTo'](x / k / 2, y / k / 2)); g.closePath(); g.fillStyle = 'rgba(143,224,191,.3)'; g.fill(); g.lineWidth = Math.max(4, ov.width / 160); g.strokeStyle = '#8FE0BF'; g.stroke(); }
      $('#a5cam-hint').textContent = liveQuad ? 'Đã thấy đủ 4 góc, giữ yên tay' : 'Đặt giấy trên nền tối, lấy đủ 4 góc'; }
    liveTimer = setTimeout(live, 220);
  }
  $('#a5shot').onclick = async () => {
    const v = $('#a5cam'), b = $('#a5shot'); if (b.disabled || !v.videoWidth) return; b.disabled = true; clearTimeout(liveTimer);
    const run = camRun, hint = lastSeen && Date.now() - lastSeen.at < 1200 ? lastSeen.quad : null, c = await sharpest(v); let small = '';
    try { // hiện hình nhỏ ngay, trước khi xử lý xong
      const k = 200 / Math.max(c.width, c.height), t = canvasOf(c, Math.round(c.width * k), Math.round(c.height * k)); small = blobUrl(await toBlob(t, .7)); free(t); if (run === camRun) drawThumb(small); $('#a5cam-hint').textContent = 'Đã chụp, đang làm rõ…'; await pause();
      await addPage(c, c.width, c.height, hint);
    } catch { note('Không đủ bộ nhớ. Gửi các trang đã chụp rồi quét tiếp.'); }
    free(c); const p = pages[pages.length - 1]; if (screen === 'home') goHome(); if (run === camRun) { $('#a5cam-thumb img')?.remove(); drawThumb(); } if (small) URL.revokeObjectURL(small); if (run !== camRun) return; b.disabled = false;
    $('#a5cam-hint').textContent = p?.warns.length ? 'Ảnh hơi khó đọc, chạm hình nhỏ để xem' : `Xong trang ${pages.length}`; liveTimer = setTimeout(live, 900);
  };
  async function sharpest(v) { // lấy 3 khung hình sát nhau, giữ khung ít rung nhất
    let best = null, top = -1;
    for (let i = 0; i < 3; i++) { if (i) await new Promise(r => setTimeout(r, 70)); if (!v.videoWidth) break; const c = canvasOf(v, v.videoWidth, v.videoHeight), w = Math.min(600, c.width), h = Math.min(600, c.height), d = c.getContext('2d').getImageData((c.width - w) >> 1, (c.height - h) >> 1, w, h).data; let s = 0;
      for (let y = 0; y < h; y += 2) for (let x = 0; x < w - 1; x++) { const j = (y * w + x) * 4 + 1, q = d[j] - d[j + 4]; s += q * q; } if (s > top) { if (best) free(best); best = c; top = s; } else free(c); }
    return best;
  }
  $('#a5cam-close').onclick = $('#a5cam-done').onclick = () => { if (!pages.length && !cur) { show('home'); return; } goHome(); };

  // ================= CHỈNH TRANG =================
  let ei = 0, ep = null, esrc = null, eflat = null, ecanvas = null, cropping = false, job = 0, dirty = false;
  async function openEdit(i) {
    ei = i; const o = pages[i]; ep = { ...o, quad: o.quad.map(p => p.slice()) }; dirty = false; cropping = false; busy('Đang mở…'); show('edit'); $('#a5ed').width = 0;
    const tools = [...document.querySelectorAll('#a5edit button, #a5edit input')]; tools.forEach(b => b.disabled = true); // chờ ảnh mở xong mới cho bấm
    const im = await createImageBitmap(o.src); ecanvas = canvasOf(im, o.w, o.h); im.close(); esrc = ecanvas.getContext('2d').getImageData(0, 0, o.w, o.h); eflat = null; busy(''); tools.forEach(b => b.disabled = false); draw();
  }
  function closeEdit() { if (ecanvas) free(ecanvas); ecanvas = esrc = eflat = ep = null; job++; document.querySelectorAll('.a5hd').forEach(h => h.remove()); }
  function draw() {
    const cv = $('#a5ed'); $('#a5e-title').textContent = `Trang ${ei + 1}/${pages.length}`; $('#a5e-left').disabled = ei === 0; $('#a5e-right').disabled = ei === pages.length - 1; $('#a5e-crop').setAttribute('aria-pressed', cropping); $('#a5e-br').value = ep.bright;
    document.querySelectorAll('#a5edit [data-mode]').forEach(b => b.setAttribute('aria-pressed', b.dataset.mode === ep.mode)); document.querySelectorAll('.a5hd').forEach(h => h.remove());
    if (!cropping) { eflat ||= flatten(esrc, ep); const c = finish(eflat, ep); cv.width = c.width; cv.height = c.height; cv.getContext('2d').drawImage(c, 0, 0); free(c); return; }
    const k = Math.min(1, 1400 / Math.max(ep.w, ep.h)); cv.width = Math.round(ep.w * k); cv.height = Math.round(ep.h * k); drawCrop();
    ep.quad.forEach((_, i) => { const h = document.createElement('button'); h.type = 'button'; h.className = 'a5hd'; h.setAttribute('aria-label', 'Góc ' + ['trên trái', 'trên phải', 'dưới phải', 'dưới trái'][i]); let off = null;
      const go = (x, y) => { ep.quad[i] = [Math.min(ep.w, Math.max(0, x)), Math.min(ep.h, Math.max(0, y))]; eflat = null; dirty = true; ep.framed = true; drawCrop(); };
      h.onpointerdown = e => { e.preventDefault(); h.setPointerCapture(e.pointerId); const r = cv.getBoundingClientRect(); off = [e.clientX - r.left - ep.quad[i][0] * r.width / ep.w, e.clientY - r.top - ep.quad[i][1] * r.height / ep.h]; };
      h.onpointermove = e => { if (!off) return; const r = cv.getBoundingClientRect(); go((e.clientX - r.left - off[0]) * ep.w / r.width, (e.clientY - r.top - off[1]) * ep.h / r.height); }; h.onpointerup = h.onpointercancel = () => { off = null; drawCrop(); };
      h.onkeydown = e => { const d = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key]; if (d) { e.preventDefault(); go(ep.quad[i][0] + d[0] * ep.w / 100, ep.quad[i][1] + d[1] * ep.h / 100); } };
      $('.a5stage').append(h); });
    drawCrop();
  }
  function drawCrop() {
    const cv = $('#a5ed'), g = cv.getContext('2d'), k = cv.width / ep.w; g.drawImage(ecanvas, 0, 0, cv.width, cv.height); g.beginPath(); g.rect(0, 0, cv.width, cv.height); ep.quad.forEach(([x, y], i) => g[i ? 'lineTo' : 'moveTo'](x * k, y * k)); g.closePath(); g.fillStyle = 'rgba(10,30,22,.55)'; g.fill('evenodd');
    g.beginPath(); ep.quad.forEach(([x, y], i) => g[i ? 'lineTo' : 'moveTo'](x * k, y * k)); g.closePath(); g.lineWidth = cv.width / 200; g.strokeStyle = '#FFC76B'; g.stroke();
    const r = cv.getBoundingClientRect(), s = $('.a5stage').getBoundingClientRect(); document.querySelectorAll('.a5hd').forEach((h, i) => { h.style.left = r.left - s.left + ep.quad[i][0] * r.width / ep.w + 'px'; h.style.top = r.top - s.top + ep.quad[i][1] * r.height / ep.h + 'px'; });
  }
  addEventListener('resize', () => { if (ep && cropping && esrc) drawCrop(); });
  // Bốn góc bị kéo chéo nhau thì không làm phẳng được
  const convex = q => { let s = 0; for (let i = 0; i < 4; i++) { const a = q[i], b = q[(i + 1) % 4], c = q[(i + 2) % 4], z = (b[0] - a[0]) * (c[1] - b[1]) - (b[1] - a[1]) * (c[0] - b[0]); if (z <= 0) return false; s += z; } return s > ep.w * ep.h * .01; };
  $('#a5e-crop').onclick = () => { if (!esrc) return; if (cropping && !convex(ep.quad)) return note('Bốn góc đang chéo nhau. Kéo lại cho thành hình tứ giác.'); cropping = !cropping; draw(); };
  $('#a5e-rot').onclick = () => { if (!esrc || cropping) return; ep.rot = (ep.rot + 1) % 4; dirty = true; draw(); };
  document.querySelectorAll('#a5edit [data-mode]').forEach(b => b.onclick = () => { if (!esrc || cropping) return; ep.mode = b.dataset.mode; dirty = true; draw(); });
  $('#a5e-br').oninput = () => { if (!esrc) return; ep.bright = +$('#a5e-br').value; dirty = true; const j = ++job; setTimeout(() => { if (j === job && ep && !cropping) draw(); }, 120); };
  const swap = d => { if (!esrc) return; [pages[ei], pages[ei + d]] = [pages[ei + d], pages[ei]]; ei += d; $('#a5e-title').textContent = `Trang ${ei + 1}/${pages.length}`; $('#a5e-left').disabled = ei === 0; $('#a5e-right').disabled = ei === pages.length - 1; };
  $('#a5e-left').onclick = () => swap(-1); $('#a5e-right').onclick = () => swap(1);
  $('#a5e-del').onclick = async () => { if (!esrc || !await ask('Xoá trang này?', 'Xoá trang')) return; URL.revokeObjectURL(pages[ei].url); pages.splice(ei, 1); closeEdit(); await goHome(); };
  $('#a5e-ok').onclick = async () => {
    if (!esrc) return; if (cropping && !convex(ep.quad)) return note('Bốn góc đang chéo nhau. Kéo lại cho thành hình tứ giác.');
    if (dirty) { busy('Đang lưu…'); await pause(); eflat ||= flatten(esrc, ep); ep.warns = KhoAnh.quality(eflat); ep.url = pages[ei].url; await setOut(ep, finish(eflat, ep)); pages[ei] = ep; busy(''); }
    closeEdit(); goHome();
  };



/* ===================== PHẦN F. IPHONE: THANH BÊN, GHÉP MÁY TÍNH ===================== */
const keyIn = t => (String(t).match(/(?:^|[#&?\s]k=|\s)([\w-]{87})(?![\w-])/) || [])[1] || null;
async function offerKey(k) {
  if (!await KhoGui.validPub(k)) return false; if (k === ls.get('pub')) return true; const code = await KhoGui.fingerprint(k), had = !!ls.get('pub');
  if (await ask(`${had ? 'iPhone này đang ghép với một máy tính khác. ' : ''}So mã trên màn hình máy tính, mục Nạp file. Chỉ ghép khi giống hệt: ${code}`, 'Giống hệt, ghép')) { ls.set('pub', k); note('Đã ghép với máy tính.'); if (view === 'gui') drawGui(); }
  return true;
}
async function drawGui() {
  const pub = ls.get('pub'), code = pub ? await KhoGui.fingerprint(pub) : '', un = V.docs.filter(d => !d.sent).length;
  root.innerHTML = head('Gửi máy tính') + `<div class="a5list"><div class="a5c"><h3>${pub ? 'Đã ghép với máy tính' : 'Chưa ghép với máy tính'}</h3>${pub ? `<p class="a5code">${code}</p><small>Mã này phải giống mã trên máy tính, mục Nạp file.</small>` : '<p>Trên máy tính, mở Sổ hồ sơ, vào <b>Nạp file</b>, bấm “Sao chép mã ghép” rồi gửi mã đó sang iPhone và dán vào đây.</p>'}<label class="a5l" for="a5k">${pub ? 'Ghép với máy tính khác' : 'Mã ghép'}</label><input class="a5f" id="a5k" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Dán mã ghép"><button type="button" class="a5b w" id="a5kb" style="margin-top:10px">Ghép</button></div>
    <div class="a5c"><h3>${un ? `${un} tài liệu chưa gửi` : 'Đã gửi hết tài liệu'}</h3><button type="button" class="a5b g w" id="a5sp" style="margin-top:10px">${icon('send')}Chọn và gửi</button></div>
    <div class="a5c"><h3>Độ sáng ảnh quét</h3><p class="a5s">Kéo sang trái nếu ảnh thường bị sáng quá.</p><input type="range" id="a5br" min="-50" max="50" step="5" aria-label="Độ sáng mặc định" style="width:100%;height:36px;accent-color:#2f6f6b"></div>
    <div class="a5c"><h3>Dữ liệu văn bản trên iPhone</h3><p class="a5s">${V.vb.length} văn bản, ${V.docs.length} tài liệu. iPhone có thể tự dọn khi thiếu bộ nhớ, nên máy tính mới là nơi lưu chính.</p><button type="button" class="a5b r w" id="a5wipe" style="margin-top:10px">Xoá văn bản và tài liệu</button></div></div>`;
  $('#a5kb').onclick = async () => { const k = keyIn($('#a5k').value); if (!k || !await offerKey(k)) note('Mã ghép chưa đúng. Sao chép lại đủ cả dòng.'); }; $('#a5sp').onclick = sendPick; $('#a5br').value = defBright(); $('#a5br').onchange = e => ls.set('bright', e.target.value);
  $('#a5wipe').onclick = async () => { if (await ask(`Xoá toàn bộ văn bản và tài liệu trên iPhone?${un ? ` ${un} tài liệu CHƯA gửi sang máy tính sẽ mất hẳn.` : ''} Sổ theo dõi hồ sơ không bị ảnh hưởng.`, 'Xoá hết')) { await st.wipe(); cur = null; pages = []; badge(); drawGui(); } };
}
let rail = null;
function badge() { const n = V.vb.filter(r => lateState(r) > 0).length, d = V.docs.filter(x => PHONE ? !x.sent : !usedDocs().has(x.id)).length; for (const [k, v] of [['vb', n], [PHONE ? 'gui' : 'nap', d]]) { const b = $(`[data-a5b="${k}"]`); if (b) { b.hidden = !v; b.textContent = v > 99 ? '99+' : v; } } }
function railOpen(o) { rail.classList.toggle('o', o); $('#a5shade').hidden = !o; $('#a5tg').setAttribute('aria-expanded', o); $('#a5tg').setAttribute('aria-label', o ? 'Thu gọn thanh bên' : 'Mở rộng thanh bên'); }
function railHide(h) { document.body.classList.toggle('a5hide', h); $('#a5peek').hidden = !h; railOpen(false); ls.set('hide', h ? '1' : null); }
function buildPhone() {
  document.body.classList.add('a5ph'); root.className = 'a5v a5phone'; document.querySelector('#list').after(root); rail = document.createElement('nav'); rail.id = 'a5rail'; rail.setAttribute('aria-label', 'Thanh điều hướng');
  const N = (id, ic, name, b, cls = '') => `<button type="button" class="n ${cls}" data-go="${id}" aria-label="${name}">${icon(ic)}<span>${name}</span>${b ? `<b data-a5b="${id}" hidden></b>` : ''}</button>`;
  rail.innerHTML = `<button type="button" id="a5tg">${icon('menu')}</button><div class="in"><div class="lg"><i>A5</i><div>Sổ hồ sơ<small>Quản lý cư trú</small></div></div>${N('find', 'search', 'Tìm kiếm')}<hr>${N('so', 'book', 'Sổ theo dõi hồ sơ')}${N('vb', 'doc', 'Văn bản đến, đi', 1)}${N('tl', 'folder', 'Tài liệu')}${N('scan', 'cam', 'Quét giấy tờ', 0, 'scan')}<hr>${N('gui', 'send', 'Gửi máy tính', 1)}${N('set', 'cog', 'Cài đặt')}${N('lock', 'lock', 'Khóa màn hình')}<div style="flex:1"></div>${N('hide', 'hide', 'Ẩn thanh bên')}</div>`;
  document.body.append(rail); document.body.insertAdjacentHTML('beforeend', `<button type="button" id="a5shade" aria-label="Đóng thanh bên" hidden></button><button type="button" id="a5peek" aria-label="Hiện thanh bên" hidden>${icon('menu')}</button>`);
  $('#a5tg').onclick = () => railOpen(!rail.classList.contains('o')); $('#a5shade').onclick = () => railOpen(false); $('#a5peek').onclick = () => railHide(false);
  const act = { find: () => { const i = $(view === 'vb' ? '#a5q1' : view === 'tl' ? '#a5q2' : '#q') || (go('so'), $('#q')); scrollTo(0, 0); i.focus(); }, scan: newScan, set: () => $('#btnSet').click(), lock: () => $('#btnLock').click(), hide: () => railHide(true) };
  rail.querySelectorAll('[data-go]').forEach(b => b.onclick = () => { railOpen(false); const k = b.dataset.go; act[k] ? act[k]() : go(k); });
  if (ls.get('hide')) railHide(true); else railOpen(false);
  const lk = $('#lock'), onLock = () => { if (!lk.hidden) { if (screen === 'camera') { show('home'); store().catch(fail); } if ($('#a5dlg').open) $('#a5dlg').close(); } }; new MutationObserver(onLock).observe(lk, { attributes: true, attributeFilter: ['hidden'] });
  document.addEventListener('visibilitychange', () => { if (screen !== 'camera') return; document.hidden ? stopCam() : lk.hidden && startCam(); });
  go('so'); st.load().then(() => { badge(); const k = keyIn(location.hash); if (k) { const wait = setInterval(() => { if (lk.hidden) { clearInterval(wait); offerKey(k); } }, 300); } }).catch(fail);
}

/* ===================== PHẦN G. MÁY TÍNH: MỤC MỚI TRÊN THANH BÊN, NẠP FILE ===================== */
let running = false;
function drawNap() {
  const wait = V.docs.filter(d => !usedDocs().has(d.id)).sort((a, b) => b.created.localeCompare(a.created));
  root.innerHTML = head('Nạp file', 'Bản quét từ iPhone, PDF, ảnh, Word: kéo vào đây, app tự nhận ra', '') + `<div class="a5list"><div class="a5c"><div class="a5drop" id="a5dz" role="button" tabindex="0"><b>Kéo file vào đây, hoặc bấm để chọn</b>.enc từ iPhone, PDF, ảnh, Word .docx, file thay đổi từ iPhone .json</div><ul class="a5log" id="a5log" aria-live="polite"></ul></div>
    <div class="a5c"><h3>Chờ vào sổ (${wait.length})</h3><div class="a5list" style="margin-top:10px">${wait.map(d => `<div class="a5row" style="margin:0" data-id="${d.id}"><b style="flex:1;min-width:180px;font-weight:600;overflow-wrap:anywhere">${esc(d.name)}</b><small>${dmy(d.created)}</small><button type="button" class="a5b" data-v>Xem</button>${d.kind === 'word' ? '' : '<button type="button" class="a5b" data-j>Lấy ảnh JPG</button>'}<button type="button" class="a5b p" data-s>Vào sổ</button><button type="button" class="a5b r" data-x>Xoá</button></div>`).join('') || '<p class="a5s">Không có tài liệu nào đang chờ.</p>'}</div></div>
    <div class="a5c"><h3>Ghép với iPhone</h3><div class="a5row" style="align-items:center;gap:22px"><div id="a5qr" style="width:200px;background:#fff;border-radius:14px;overflow:hidden"></div><div style="flex:1 1 280px"><p>Bấm “Sao chép mã ghép”, gửi sang iPhone, rồi dán vào mục <b>Gửi máy tính</b> trên điện thoại. Nếu dùng Safari, có thể quét mã QR này bằng Camera.</p><p class="a5code" id="a5fp"></p><small>So mã này trên hai máy, giống hệt mới bấm ghép. Mã ghép không mở được tài liệu.</small><div class="a5row"><button type="button" class="a5b" id="a5cp">Sao chép mã ghép</button></div></div></div></div></div>`;
  const z = $('#a5dz'); z.onclick = () => fileInput('.enc,.json,.pdf,.docx,image/*', takeFiles); z.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); z.click(); } }; z.ondragover = e => { e.preventDefault(); z.classList.add('on'); }; z.ondragleave = () => z.classList.remove('on'); z.ondrop = e => { e.preventDefault(); z.classList.remove('on'); takeFiles([...e.dataTransfer.files]); };
  root.querySelectorAll('[data-id]').forEach(x => { const d = docOf(x.dataset.id); x.querySelector('[data-v]').onclick = () => viewDoc(d); x.querySelector('[data-s]').onclick = async () => { tab = 'den'; let text = ''; if (d.kind === 'word') text = await st.file(d).then(f => f.arrayBuffer()).then(b => KhoDoc.docxText(new Uint8Array(b))).catch(() => ''); editVb(null, { files: [d.id], text }); };
    if (x.querySelector('[data-j]')) x.querySelector('[data-j]').onclick = async () => { try { const j = pdfJpegs(new Uint8Array(await (await st.pdf(d)).arrayBuffer())); if (!j.length) return note('PDF này không chứa ảnh quét để lấy ra.'); j.forEach((b, i) => setTimeout(() => download(new Blob([b], { type: 'image/jpeg' }), `${fileSafe(d.name)}${j.length > 1 ? ` - trang ${i + 1}` : ''}.jpg`), i * 350)); } catch (e) { fail(e); } };
    x.querySelector('[data-x]').onclick = async () => { if (await ask(`Xoá “${d.name}”? File được chuyển vào thư mục đã xoá của Sổ hồ sơ.`, 'Xoá')) { await delDoc(d); drawNap(); } }; });
  st.keys().then(async k => { if (!$('#a5qr')) return; $('#a5qr').innerHTML = KhoQR.svg(APP_URL + '#k=' + k.pub); $('#a5fp').textContent = await KhoGui.fingerprint(k.pub); $('#a5cp').onclick = () => navigator.clipboard.writeText(k.pub).then(() => note('Đã sao chép mã ghép.'), () => window.prompt('Bấm Ctrl + C để sao chép:', k.pub)); }).catch(fail);
}
async function takeFiles(files) {
  if (running) return note('Đang nạp, chờ một chút.'); running = true; const lines = [];
  const say = () => { const u = $('#a5log'); if (u) { u.textContent = ''; lines.forEach(([t, c]) => { const li = document.createElement('li'); li.className = c; li.textContent = t; u.append(li); }); } };
  try { for (const f of files) { const i = lines.push([`${f.name}: đang nạp…`, '']) - 1; say(); try { lines[i] = [`${f.name}: ${await takeOne(f)}`, 'ok']; } catch (e) { lines[i] = [`${f.name}: ${e.message && /[À-ỹ]/.test(e.message) ? e.message : 'không nạp được, kiểm tra ổ đĩa và quyền truy cập thư mục.'}`, 'bad']; } say(); } } finally { running = false; }
  badge(); if (view === 'nap') { drawNap(); say(); }
}
async function takeOne(f) {
  if (/\.json$/i.test(f.name)) { let j; try { j = JSON.parse(await f.text()); } catch { throw new Error('nội dung không đúng định dạng JSON.'); } if (j?.type !== 'qlhs-iphone-changes') throw new Error('chỉ nhận file thay đổi từ iPhone của Sổ theo dõi.'); const dt = new DataTransfer(); dt.items.add(f); const i = document.getElementById('phoneIn'); i.files = dt.files; i.dispatchEvent(new Event('change')); return 'đã chuyển cho Sổ theo dõi, xem trước ở hộp vừa mở.'; }
  if (/\.(xlsx|xlsm|csv)$/i.test(f.name)) throw new Error('file Excel thì dùng nút Nhập từ Excel ở từng sổ.'); if (/\.doc$/i.test(f.name)) throw new Error('file .doc kiểu cũ chưa đọc được, hãy lưu lại thành .docx.');
  if (!/\.enc$/i.test(f.name)) { if (!/\.(pdf|docx|jpe?g|png|webp)$/i.test(f.name)) throw new Error('loại file này chưa hỗ trợ.'); await addFile(f); return 'đã vào mục Chờ vào sổ.'; }
  const { meta, parts } = await KhoGui.unpack(await st.keys(), new Uint8Array(await f.arrayBuffer())), items = meta.kind === 'goi' && Array.isArray(meta.items) ? meta.items : [{ type: 'doc', id: meta.id, name: meta.name, kind: meta.kind, pages: meta.pages, created: meta.createdAt, n: parts.length }];
  let at = 0, nd = 0, old = 0, nv = 0; const map = {};
  for (const it of items.filter(x => x?.type === 'doc')) {
    const bl = parts.slice(at, at += it.n | 0), pg = Array.isArray(it.pages) ? it.pages.map(p => ({ w: p?.w | 0, h: p?.h | 0 })) : [];
    if (!/^[0-9a-f-]{36}$/.test(it.id) || !['scan', 'pdf'].includes(it.kind) || !bl.length || (it.kind === 'scan' && (pg.length !== bl.length || pg.some(p => p.w < 1 || p.h < 1)))) throw new Error('nội dung gói không đúng cấu trúc.');
    const had = V.docs.find(d => d.id === it.id || d.src === it.id); if (had && had.n === bl.length && had.size === bl.reduce((s, b) => s + b.length, 0)) { old++; map[it.id] = had.id; continue; }
    const d = { id: had ? newId() : it.id, src: it.id, n: bl.length, size: bl.reduce((s, b) => s + b.length, 0), name: clean(it.name, 150) || 'Bản quét', kind: 'pdf', pages: [], created: isNaN(new Date(it.created)) ? new Date().toISOString() : new Date(it.created).toISOString(), t: Date.now() };
    await st.putFile(d, it.kind === 'pdf' ? new Blob([bl[0]], { type: 'application/pdf' }) : makePdf(pg.map((p, i) => ({ ...p, bytes: bl[i] }))), '.pdf'); V.docs.push(d); map[it.id] = d.id; nd++;
  }
  for (const it of items.filter(x => x?.type === 'vb')) { const r = cleanVb(it.rec), o = V.vb.find(x => x.id === r.id); r.files = r.files.map(x => map[x] || V.docs.find(d => d.src === x)?.id || x); if (o && o.t >= r.t) continue; V.vb = [...V.vb.filter(x => x.id !== r.id), r]; nv++; }
  await st.save(); return [nd && `${nd} tài liệu mới`, nv && `${nv} văn bản được cập nhật vào sổ`, old && `${old} tài liệu đã có, không nạp lại`].filter(Boolean).join(', ') || 'không có gì mới.';
}
function buildPC() {
  root.id = 'pg-a5v'; root.className = 'a5v pc5'; const host = document.getElementById('pg-set'); host.after(root);
  const mk = (after, id, ic, name) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'nav'; b.dataset.tip = name; b.dataset.a5n = id; b.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${PATH[ic]}"/></svg><span class="st-x">${name}</span><span class="nbadge" data-a5b="${id}" hidden></span>`; b.onclick = () => go(id); after.after(b); return b; };
  mk(mk(document.querySelector('.nav[data-page="vb"]'), 'vb', 'doc', 'Văn bản đến, đi'), 'nap', 'imp', 'Nạp file');
  const pgs = ['so', 'dvc', 'vb', 'set'].map(k => document.getElementById('pg-' + k)); // Sổ hồ sơ mở trang của nó thì trang mới tự ẩn đi
  new MutationObserver(() => { if (view && pgs.some(p => !p.hidden)) { view = ''; root.hidden = true; $$('[data-a5n]').forEach(b => b.classList.remove('on')); } }).observe(document.getElementById('pg-so').parentNode, { subtree: false, childList: false, attributes: false, characterData: false, ...{ attributes: true, subtree: true, attributeFilter: ['hidden'] } });
  const lk = document.getElementById('lockScr'); if (lk) new MutationObserver(() => { if (!lk.hidden && $('#a5dlg').open) $('#a5dlg').close(); }).observe(lk, { attributes: true, attributeFilter: ['hidden'] });
  const wait = setInterval(() => { if (st.ready() && document.getElementById('start').hidden) { clearInterval(wait); st.load().then(badge).catch(fail); } }, 600);
}

/* ===================== CHUYỂN TRANG ===================== */
async function go(v) {
  if (PC) { if (!st.ready()) return note('Mở thư mục dữ liệu trước đã.'); try { await st.load(); } catch (e) { return fail(e); } ['so', 'dvc', 'vb', 'set'].forEach(k => document.getElementById('pg-' + k).hidden = true); $$('.nav').forEach(b => b.classList.toggle('on', b.dataset.a5n === v)); renderSide(); scrollTo(0, 0); }
  else { rail?.querySelectorAll('[data-go]').forEach(b => b.dataset.go === v ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')); document.body.classList.toggle('a5on', v !== 'so'); }
  if (v !== view) q = ''; view = v; root.hidden = v === 'so'; if (v === 'so') { root.innerHTML = ''; return; } root.innerHTML = '';
  ({ vb: drawVb, tl: drawTl, gui: drawGui, nap: drawNap })[v](); badge(); if (PHONE) scrollTo(0, 0);
}
PC ? buildPC() : buildPhone();
})();
