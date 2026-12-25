const MAX_BYTES = 50 * 1024 * 1024;
const $ = (id) => document.getElementById(id);

function setStatus(text, bad = false) {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
}

const showMs = (id, ms) => { $(id).textContent = `${Number(ms).toFixed(2)} ms`; };

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

async function request(url, options) {
  const response = await fetch(url, options);
  if (response.ok) return response;
  const body = await response.json().catch(() => ({}));
  throw new Error(typeof body.detail === "string" ? body.detail : `Request failed (${response.status}).`);
}

async function upload(file) {
  if (file.size > MAX_BYTES) return setStatus(`${file.name} is larger than the 50 MB limit.`, true);
  setStatus(`Encrypting ${file.name}…`);
  $("picker").disabled = true;
  try {
    const body = new FormData();
    body.append("file", file);
    const result = await (await request("/upload", { method: "POST", body })).json();
    showMs("encrypt", result.encrypt_ms);
    showMs("storage", result.storage_ms);
    setStatus(`${result.name} is encrypted and stored.`);
    await refresh();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    $("picker").disabled = false;
    $("picker").value = "";
  }
}

async function download(file, button) {
  const label = file.name ?? file.file_id;
  button.disabled = true;
  setStatus(`Decrypting ${label}…`);
  try {
    const response = await request(`/download/${file.file_id}`);
    const url = URL.createObjectURL(await response.blob());
    const link = Object.assign(document.createElement("a"), { href: url, download: label });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    showMs("decrypt", response.headers.get("X-Decrypt-Ms"));
    showMs("storage", response.headers.get("X-Storage-Ms"));
    setStatus(`${label} was verified and decrypted.`);
  } catch (error) {
    setStatus(`${label}: ${error.message}`, true);
  } finally {
    button.disabled = false;
  }
}

function row(file) {
  const tr = document.createElement("tr");
  const name = tr.insertCell();
  name.textContent = file.tampered ? `${file.file_id} (failed integrity check)` : file.name;
  name.classList.toggle("bad", file.tampered);
  const size = tr.insertCell();
  size.className = "num";
  size.textContent = file.tampered ? "" : formatSize(file.size);
  tr.insertCell().textContent = file.tampered ? "" : new Date(file.uploaded_at).toLocaleString();
  const button = document.createElement("button");
  button.textContent = "Download";
  button.addEventListener("click", () => download(file, button));
  tr.insertCell().append(button);
  return tr;
}

async function refresh() {
  const files = await (await request("/files")).json();
  $("files").replaceChildren(...files.map(row));
  $("empty").hidden = files.length > 0;
}

$("picker").addEventListener("change", (event) => {
  if (event.target.files[0]) upload(event.target.files[0]);
});
for (const type of ["dragover", "dragleave", "drop"]) {
  $("drop").addEventListener(type, (event) => {
    event.preventDefault();
    $("drop").classList.toggle("over", type === "dragover");
    if (type === "drop" && event.dataTransfer.files[0]) upload(event.dataTransfer.files[0]);
  });
}
refresh().catch((error) => setStatus(error.message, true));
