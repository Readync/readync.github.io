// Send to Readync: what a Mihon backup says you've read, kept small, sealed with your pairing
// key and dropped in your private ntfy topic for Readync to pick up. Runs in the browser (and in
// Node for tests). Field numbers follow Mihon's backup models (mihonapp/mihon), as Readync's own
// reader does.

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Protobuf fields of one message: number -> list of [wireType, value]. */
function fields(buf) {
  const out = new Map();
  let i = 0;
  const varint = () => {
    let r = 0n, shift = 0n, b;
    do {
      if (i >= buf.length) throw new Error("truncated");
      b = buf[i++];
      r |= BigInt(b & 0x7f) << shift;
      shift += 7n;
    } while (b & 0x80);
    return r;
  };
  while (i < buf.length) {
    const key = varint();
    const no = Number(key >> 3n), wt = Number(key & 7n);
    let v;
    if (wt === 0) v = varint();
    else if (wt === 1) { v = buf.subarray(i, i + 8); i += 8; }
    else if (wt === 2) { const n = Number(varint()); v = buf.subarray(i, i + n); i += n; }
    else if (wt === 5) { v = buf.subarray(i, i + 4); i += 4; }
    else throw new Error("not a backup");
    if (i > buf.length) throw new Error("truncated");
    if (!out.has(no)) out.set(no, []);
    out.get(no).push([wt, v]);
  }
  return out;
}

const first = (f, n) => (f.get(n) || [])[0];
const str = (f, n) => { const x = first(f, n); return x && x[0] === 2 ? dec.decode(x[1]) : null; };
const big = (f, n) => { const x = first(f, n); return x && x[0] === 0 ? x[1] : null; };
const num = (f, n) => { const b = big(f, n); return b === null ? null : Number(BigInt.asIntN(64, b)); };
const bool = (f, n) => { const b = big(f, n); return b !== null && b !== 0n; };
const float = (f, n) => {
  const x = first(f, n);
  if (!x || x[0] !== 5) return null;
  return new DataView(x[1].buffer, x[1].byteOffset, 4).getFloat32(0, true);
};
const msgs = (f, n) => (f.get(n) || []).filter((x) => x[0] === 2).map((x) => fields(x[1]));

async function gunzipIfNeeded(bytes) {
  if (bytes.length > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    const s = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }
  return bytes;
}

async function gzip(bytes) {
  const s = new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(s).arrayBuffer());
}

/**
 * The reading in a backup: each series with something read in it, and only the chapters or
 * issues you've started (read, part-way, or in your history). Throws when it isn't a backup.
 */
export async function progressOf(bytes, from) {
  if (!bytes.length) throw new Error("The file arrived empty");
  let raw;
  try { raw = await gunzipIfNeeded(bytes); } catch { throw new Error("That file isn't a Mihon backup (it didn't unpack)"); }
  let top;
  try { top = fields(raw); } catch { throw new Error("That file isn't a Mihon backup"); }
  const series = [];
  for (const m of msgs(top, 1)) {
    const title = (str(m, 3) || "").trim();
    if (!title) continue;
    const history = new Map();
    for (const h of msgs(m, 104)) { const u = str(h, 1); if (u) history.set(u, num(h, 2) || 0); }
    const ch = [];
    for (const c of msgs(m, 16)) {
      const url = str(c, 1) || "";
      const read = bool(c, 4);
      const page = num(c, 6) || 0;
      const at = history.get(url) || 0;
      if (!read && page <= 0 && at <= 0) continue;
      const n = float(c, 9);
      ch.push([url, str(c, 2) || "", n !== null && n >= 0 ? Math.round(n * 1000) / 1000 : null, read ? 1 : 0, page, at > 0 ? Math.floor(at / 1000) : 0]);
    }
    if (!ch.length) continue;
    const tr = msgs(m, 18).map((t) => {
      const id = big(t, 100) || big(t, 3) || 0n;
      return [num(t, 1) || 0, BigInt.asIntN(64, id).toString(), float(t, 6) || 0];
    });
    const s = { src: BigInt.asIntN(64, big(m, 1) || 0n).toString(), u: str(m, 2) || "", t: title, ch };
    const a = (str(m, 5) || "").trim(); if (a) s.a = a;
    const cover = str(m, 9); if (cover && cover.startsWith("http")) s.c = cover;
    if (first(m, 100)) s.f = bool(m, 100);
    if (tr.length) s.tr = tr;
    series.push(s);
  }
  if (!top.has(1)) throw new Error(top.size ? "That backup has no library in it (keep Library entries ticked when you create it)" : "That file isn't a Mihon backup");
  return { v: 1, at: Date.now(), from: from || "Another device", s: series };
}

const b64 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

/** The progress sealed for Readync: "rdy1:" + base64(iv + AES-GCM(gzip(JSON))). */
export async function seal(progress, keyB64url) {
  const key = await crypto.subtle.importKey("raw", unb64url(keyB64url), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = await gzip(enc.encode(JSON.stringify(progress)));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, body));
  const all = new Uint8Array(iv.length + ct.length);
  all.set(iv); all.set(ct, iv.length);
  return "rdy1:" + b64(all);
}

/** Dropped in the topic. A browser that's refused the answer (CORS) still delivers it. */
export async function drop(relay, topic, text) {
  const url = relay.replace(/\/+$/, "") + "/" + encodeURIComponent(topic);
  try {
    const r = await fetch(url, { method: "POST", body: text, headers: { "Content-Type": "text/plain" } });
    if (!r.ok) throw new Error("The relay answered " + r.status);
    return true;
  } catch (e) {
    if (e instanceof TypeError) {
      await fetch(url, { method: "POST", body: text, mode: "no-cors", headers: { "Content-Type": "text/plain" } });
      return true;
    }
    throw e;
  }
}
