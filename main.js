import { KEY_TYPES, CIPHERS, generateKeyPair, encryptFile, decryptFile } from './crypto.js';

const $ = (id) => document.getElementById(id);
const tabs = { encrypt: 'tabEncrypt', decrypt: 'tabDecrypt', keys: 'tabKeys' };

let mode = 'encrypt';
let file = null;

for (const [id, type] of Object.entries(KEY_TYPES)) {
  $('keyType').add(new Option(type.label, id));
}
for (const [id, cipher] of Object.entries(CIPHERS)) {
  $('cipher').add(new Option(cipher.name, id));
}
$('keyType').value = '3';

function formatSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / 1048576).toFixed(1) + ' MB';
}

function setMessage(text, kind = '') {
  $('message').textContent = text;
  $('message').className = kind;
}

function usingPassword() {
  return $('method').value === 'password';
}

function updateSubmit() {
  const secret = usingPassword() ? $('passwordInput').value : $('keyInput').value.trim();
  $('submit').disabled = !(file && secret);
}

function updateView() {
  const inKeysTab = mode === 'keys';
  const keyName = mode === 'encrypt' ? 'Public key' : 'Private key';

  $('panelMain').hidden = inKeysTab;
  $('panelKeys').hidden = !inKeysTab;
  for (const [name, id] of Object.entries(tabs)) {
    $(id).classList.toggle('active', name === mode);
  }

  $('cipherField').hidden = mode !== 'encrypt';
  $('keyField').hidden = usingPassword();
  $('passwordField').hidden = !usingPassword();
  $('keyLabel').textContent = keyName;
  $('method').options[0].text = keyName;
  $('submit').textContent = mode === 'encrypt' ? 'Encrypt file' : 'Decrypt file';

  setMessage('');
  updateSubmit();
}

function showFile(chosen) {
  file = chosen || null;
  const label = $('dropLabel');
  const bold = document.createElement('b');
  label.replaceChildren();
  if (file) {
    bold.textContent = file.name;
    label.append(bold, ` (${formatSize(file.size)})`);
  } else {
    bold.textContent = 'Choose a file';
    label.append(bold, ' or drop it here');
  }
  setMessage('');
  updateSubmit();
}

function download(bytes, filename) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([bytes]));
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

for (const [name, id] of Object.entries(tabs)) {
  $(id).onclick = () => {
    mode = name;
    updateView();
  };
}

$('method').onchange = updateView;
$('keyInput').oninput = updateSubmit;
$('passwordInput').oninput = updateSubmit;
$('dropzone').onclick = () => $('fileInput').click();
$('fileInput').onchange = (event) => showFile(event.target.files[0]);

for (const type of ['dragenter', 'dragover']) {
  $('dropzone').addEventListener(type, (event) => {
    event.preventDefault();
    $('dropzone').classList.add('over');
  });
}
for (const type of ['dragleave', 'drop']) {
  $('dropzone').addEventListener(type, (event) => {
    event.preventDefault();
    $('dropzone').classList.remove('over');
  });
}
$('dropzone').addEventListener('drop', (event) => showFile(event.dataTransfer.files[0]));

$('submit').onclick = async () => {
  $('submit').disabled = true;
  setMessage('Working...');
  await new Promise((resolve) => setTimeout(resolve, 30));

  try {
    const data = new Uint8Array(await file.arrayBuffer());
    const keyText = usingPassword() ? '' : $('keyInput').value;
    const password = usingPassword() ? $('passwordInput').value : null;

    if (mode === 'encrypt') {
      const cipherId = Number($('cipher').value);
      const output = await encryptFile({ name: file.name, data, cipherId, keyText, password });
      download(output, file.name + '.enc');
      setMessage('Encrypted. Your download has started.', 'ok');
    } else {
      const result = await decryptFile({ data, keyText, password: password ?? '' });
      download(result.data, result.name);
      setMessage('Decrypted as ' + result.name + '. Your download has started.', 'ok');
    }
  } catch (error) {
    setMessage(error.message || 'Something went wrong.', 'err');
  }
  updateSubmit();
};

$('generate').onclick = async () => {
  $('generate').disabled = true;
  $('publicOut').value = '';
  $('privateOut').value = '';
  try {
    const keys = await generateKeyPair(Number($('keyType').value));
    $('publicOut').value = keys.publicKey;
    $('privateOut').value = keys.privateKey;
  } catch (error) {
    $('publicOut').value = error.message || 'Key generation failed.';
  }
  $('generate').disabled = false;
};

updateView();
