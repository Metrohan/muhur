const MAX_PAYLOAD = 64 * 1024;
const encoder = new TextEncoder();

function associatedData(vaultId, recordId, revisionId) {
  const ids = [vaultId, recordId, revisionId];
  if (!ids.every(id => typeof id === "string" && id.length === 32 && /^[0-9a-f]+$/.test(id))) {
    throw new Error("Invalid record identity");
  }
  return encoder.encode(`parola-kasasi/record/1:${ids.join(":")}`);
}

export async function seal(key, payload, vaultId, recordId, revisionId) {
  if (key.length !== 32 || payload.length > MAX_PAYLOAD) {
    throw new Error("Invalid key or payload length");
  }
  const additionalData = associatedData(vaultId, recordId, revisionId);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const handle = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData, tagLength: 128 }, handle, payload);
  const envelope = new Uint8Array(12 + encrypted.byteLength);
  envelope.set(iv);
  envelope.set(new Uint8Array(encrypted), 12);
  return envelope;
}

export async function openRecord(key, envelope, vaultId, recordId, revisionId) {
  if (key.length !== 32 || envelope.length < 28 || envelope.length > MAX_PAYLOAD + 28) {
    throw new Error("Invalid key or envelope length");
  }
  const additionalData = associatedData(vaultId, recordId, revisionId);
  const handle = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  const iv = envelope.subarray(0, 12);
  const encrypted = envelope.subarray(12);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData, tagLength: 128 }, handle, encrypted,
  ));
}
