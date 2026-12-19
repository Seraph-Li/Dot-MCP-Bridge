import path from 'node:path';
import fs from 'node:fs';
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

export function safeDirectory(dir) {
  if (
    !path.isAbsolute(dir) ||
    path.resolve(dir) !== dir ||
    dir === path.parse(dir).root ||
    (process.platform === 'win32' && !/^[a-z]:\\/i.test(dir))
  )
    throw Error('invalid directory');
  let p = path.parse(dir).root;
  for (const segment of dir.slice(p.length).split(path.sep)) {
    p = path.join(p, segment);
    const st = fs.lstatSync(p);
    if (!st.isDirectory() || st.isSymbolicLink()) throw Error('unsafe path');
  }
}
function writeAtomic(file, bytes) {
  const old = fs.lstatSync(file, { throwIfNoEntry: false });
  if (old && (!old.isFile() || old.isSymbolicLink())) throw Error('unsafe file');
  const tmp = file + '.' + randomBytes(12).toString('hex') + '.tmp';
  fs.writeFileSync(tmp, bytes, { flag: 'wx', mode: 0o600 });
  try {
    fs.renameSync(tmp, file);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}
// Refuse to overwrite a profile in use. A process killed without close()
// may leave this marker behind. Do not guess whether its owner has exited.
export function lockProfile(dir) {
  safeDirectory(dir);
  const lock = path.join(dir, '.bridge.lock');
  try {
    fs.writeFileSync(lock, String(process.pid), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code === 'EEXIST') throw Error('Profile is locked. Check .bridge.lock before restarting.');
    throw error;
  }
  return () => fs.unlinkSync(lock);
}

// Bind each encrypted profile to the application namespace and HTTPS issuer.
export function openEventVault(dir, key, origin, namespace) {
  safeDirectory(dir);
  if (!Buffer.isBuffer(key) || key.length !== 32) throw Error('invalid key');
  const file = path.join(dir, 'events.vault');
  const aad = Buffer.from('dot-mcp-bridge-v1\n' + origin + '\n' + namespace);
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  let data = {};
  if (st) {
    if (!st.isFile() || st.size < 30 || st.size > 262144) throw Error('invalid vault');
    const buf = fs.readFileSync(file);
    const decipher = createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
    decipher.setAAD(aad);
    decipher.setAuthTag(buf.subarray(12, 28));
    data = JSON.parse(
      Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8'),
    );
  }
  return {
    get: (k) => structuredClone(data[k] ?? null),
    set(k, value) {
      const next = { ...data, [k]: structuredClone(value) };
      // Invalidate the destination in the same write as an OAuth revocation.
      if (k === 'auth' && !value) next.subscription = null;
      const iv = randomBytes(12),
        cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(aad);
      const encrypted = Buffer.concat([cipher.update(JSON.stringify(next), 'utf8'), cipher.final()]);
      if (encrypted.length > 262116) throw Error('oversize');
      writeAtomic(file, Buffer.concat([iv, cipher.getAuthTag(), encrypted]));
      data = next;
    },
    clear() {
      if (fs.lstatSync(file, { throwIfNoEntry: false })?.isFile()) fs.unlinkSync(file);
      data = {};
    },
  };
}
