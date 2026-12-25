# Cloud Data Encryption

A web app that encrypts files with AES-256-GCM before they reach cloud storage, and verifies and decrypts them on download.

**Author:** Zikriya Shahid<br>
**Internship provider:** Zyvnex<br>
**Demo video:** [docs/demo.mp4](docs/demo.mp4) (39 seconds)

![Dashboard](docs/images/dashboard.png)

## Contents

1. [Project overview and objectives](#project-overview-and-objectives)
2. [Features](#features)
3. [Security concepts](#security-concepts)
4. [Methodology](#methodology)
5. [Tools and technologies used](#tools-and-technologies-used)
6. [Installation and setup](#installation-and-setup)
7. [Usage and screenshots](#usage-and-screenshots)
8. [System workflow and architecture](#system-workflow-and-architecture)
9. [Implementation](#implementation)
10. [Testing and results](#testing-and-results)
11. [Findings](#findings)
12. [Challenges](#challenges)
13. [Limitations and future improvements](#limitations-and-future-improvements)
14. [Conclusion](#conclusion)
15. [References](#references)

## Project overview and objectives

Files in cloud storage can be exposed by a misconfigured bucket, a leaked credential or a copied backup. If the files are encrypted before they are stored, whoever gets a copy still cannot read them. Encryption alone does not show whether a file was altered, so the app also has to detect tampering.

This project does both with **envelope encryption**. Each file is encrypted with its own random key, and that key is then encrypted with a master key that is never stored next to the data.

The objectives were to:

- encrypt every file with AES-256-GCM before it is stored
- give each file its own key, protected by a master key
- never write plaintext or an unprotected key to the server's disk
- detect any change to a stored file or its metadata, and refuse to return it
- work with a local folder or Google Cloud Storage without changing the encryption code
- show how long encryption and decryption take

## Features

- Upload by drag and drop or file picker, up to 50 MB per file
- A new 256-bit key and new 96-bit IVs for every upload
- File names are encrypted as well as contents
- Tampered files are blocked with a `403` error and a clear message
- Encryption, decryption and storage times shown in milliseconds
- Local folder or Google Cloud Storage, chosen by one setting
- Docker image, with steps for Google Cloud Run
- Interactive API documentation at `/docs`

## Security concepts

**Confidentiality.** Only someone with the key should be able to read a file. The app uses AES-256, a symmetric cipher: the same 256-bit key encrypts and decrypts.

**Integrity and authenticity.** Encryption alone does not show whether data was altered. Galois/Counter Mode (GCM) is *authenticated* encryption: it also produces a 128-bit tag. If one bit of the ciphertext or the tag changes, the check fails and nothing is returned.

**Initialization vector (IV).** GCM needs an IV that is never repeated with the same key. The app creates a random 96-bit IV for every encryption, so uploading the same file twice gives two different ciphertexts.

**Envelope encryption.** Two kinds of key are used:

| Key | Protects | Where it is kept |
|---|---|---|
| Data encryption key (DEK), one per file | The file and its name | Beside the file, but only in encrypted form |
| Master key, or key encryption key (KEK) | The data keys | In `.env` or Secret Manager, never in storage |

Someone who learns one data key can read one file only. Someone who copies the whole storage can read none.

**Associated data.** GCM can also authenticate information that stays readable. Each tag covers the file's id, size and upload time, so these cannot be edited or moved to another file unnoticed.

**Threats considered**

| Threat | Protection |
|---|---|
| Storage is leaked, copied or misconfigured | Files and names are encrypted, and the master key is not there |
| A stored file or its metadata is altered | The tag check fails and the download is refused |
| Two stored files are swapped | Each tag is tied to the file's id |
| Plaintext is left on the server's disk | Uploads are processed in memory only |
| A crafted id is used to reach other files on the server | Ids must be exactly 32 hexadecimal characters |
| Someone reaches the app itself | **Not covered:** the app has no login, so it must be kept private |
| The server is taken over | **Not covered:** the server holds the master key in memory |

## Methodology

The project went through these stages:

1. **Requirements.** The encryption method, key and IV sizes, 50 MB limit, storage options and tamper response were fixed before coding started.
2. **Platform check.** Google Cloud Run's limits were compared with the requirements. This showed that HTTP/2 was needed for files over 32 MB, which decided the choice of server.
3. **Design.** Encryption, storage, upload handling and web routes were separated into modules, so that each could be tested or replaced alone.
4. **Implementation.** The encryption module, both storage options, the API and the dashboard were built.
5. **Security testing.** Stored files and metadata were deliberately altered, shortened, swapped and opened with the wrong key, to confirm that each case is refused.
6. **System testing.** The app was checked in a browser and in Docker, against a storage emulator, and with files up to the size limit.
7. **Measurement.** Encryption and decryption were timed at three file sizes, taking the median of 10 runs.

## Tools and technologies used

| Area | Technology | Why |
|---|---|---|
| Backend | Python, FastAPI | Small, typed API with built-in documentation |
| Encryption | `cryptography` library, AES-256-GCM | Encrypts and authenticates in one step |
| Server | Hypercorn | Supports the HTTP/2 that Cloud Run needs for uploads over 32 MB |
| Frontend | HTML, CSS, JavaScript | No framework or build step needed |
| Storage | Local folder, Google Cloud Storage | Easy to test locally, ready for the cloud |
| Packaging | Docker | The same image runs anywhere |
| Testing | pytest, fake-gcs-server | Covers both kinds of storage without a cloud account |

## Installation and setup

You need Python 3.10 or newer and Git.

**1. Get the code**

```bash
git clone https://github.com/zeek199/Cloud-Data-Encryption.git
cd Cloud-Data-Encryption
```

**2. Install the dependencies**

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**3. Create the settings file and a master key**

```bash
cp .env.example .env               # Windows: copy .env.example .env
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

Paste the printed key after `MASTER_KEY=` in `.env`. Keep a safe copy: without it, the stored files cannot be recovered. `.env` is ignored by Git, so the key is not uploaded with the code.

**4. Start the app**

```bash
hypercorn app.main:app --bind 127.0.0.1:8080
```

Open http://localhost:8080.

**Settings**

| Variable | Meaning |
|---|---|
| `MASTER_KEY` | 32 random bytes in base64. Required |
| `STORAGE_BACKEND` | `local` (default) or `gcs` |
| `LOCAL_STORE_DIR` | Folder for local storage. Default `encrypted_store` |
| `GCS_BUCKET` | Bucket name, needed when the backend is `gcs` |

**With Docker**

```bash
docker build -t cloud-encryption .
docker run --rm --env-file .env -p 8080:8080 cloud-encryption
```

Files stored this way disappear with the container.

To deploy to Google Cloud Run, follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Usage and screenshots

**Encrypt a file.** Drop it on the upload area or choose it from your computer. The page confirms when it is stored, shows how long encryption and storage took, and adds it to the list.

![A file after upload](docs/images/upload.png)

**Download a file.** Select Download. The server checks and decrypts the file before sending any of it, and the page shows the decryption time. The picture at the top of this page shows the result.

**See tampering detected.** Open a `.bin` file from `encrypted_store/` in a text editor, change something, save it, and download that file in the dashboard. The download is blocked. If a `.json` metadata file is changed instead, the list itself marks the file as "failed integrity check" the next time it loads.

![Tampered file blocked](docs/images/tamper-blocked.png)

**On a phone.** The layout adapts to small screens and to the device's dark mode.

<img src="docs/images/mobile.png" alt="Dashboard on a phone in dark mode" width="300">

**API**

| Request | Result |
|---|---|
| `POST /upload` | Encrypts and stores the form field `file`. Returns `file_id`, `encrypt_ms` and `storage_ms` |
| `GET /download/{file_id}` | Returns the decrypted file, with times in the `X-Decrypt-Ms` and `X-Storage-Ms` headers |
| `GET /files` | Lists the newest 100 files |
| `GET /docs` | Interactive documentation |

```bash
curl -F file=@report.pdf http://localhost:8080/upload
curl -o report-copy.pdf http://localhost:8080/download/<file_id>
```

| Error | Meaning |
|---|---|
| `400` | The upload has no file or is malformed |
| `403` | The integrity check failed: the file or its metadata was changed, or the master key is different |
| `404` | No such file |
| `413` | The file is larger than 50 MB |
| `422` | The file id has the wrong format |

## System workflow and architecture

```mermaid
flowchart LR
    B[Browser dashboard] -->|HTTP| A[api.py<br>FastAPI routes]
    A --> U[uploads.py<br>reads into memory]
    A --> C[crypto.py<br>envelope encryption]
    A --> S[storage.py]
    K[Master key<br>.env or Secret Manager] --> C
    S --> L[(Local folder)]
    S --> G[(Google Cloud Storage)]
```

**Upload**

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server memory
    participant T as Storage
    B->>S: File
    S->>S: Generate random data key and IV
    S->>S: Encrypt file and name with the data key
    S->>S: Encrypt the data key with the master key
    S->>T: Ciphertext, wrapped key, IVs, tags
    S->>B: File id and timings
```

**Download**

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server memory
    participant T as Storage
    B->>S: File id
    S->>T: Fetch ciphertext and metadata
    S->>S: Unwrap the data key with the master key
    S->>S: Decrypt and check the tags
    alt Every tag is valid
        S->>B: Original file
    else Anything was changed
        S->>B: 403, no file data
    end
```

**What is stored**

Each file becomes two objects:

| Object | Contents |
|---|---|
| `<id>.bin` | The encrypted file |
| `<id>.json` | The wrapped data key, encrypted name, IVs, tags, size and upload time |

Only the size and upload time are readable. They are not secret, but they are authenticated: each tag also covers the file's id, size and upload time. Editing them, or swapping two stored files, makes the check fail.

## Implementation

**Project structure**

```
app/
  crypto.py       envelope encryption
  storage.py      local folder and Google Cloud Storage
  uploads.py      reads uploads into memory, enforces the 50 MB limit
  api.py          routes and security headers
  main.py         reads settings and starts the app
  static/         dashboard
tests/test_app.py
docs/             deployment guide, screenshots and demo video
Dockerfile
```

**Encryption (`crypto.py`).** For each upload, a new data key encrypts the file and its name, and the master key then encrypts the data key:

```python
dek = os.urandom(KEY_LEN)
ciphertext, content_box = _seal(dek, plaintext, aad("content"))
name_ct, name_box = _seal(dek, name.encode(), aad("name"))
wrapped, dek_box = _seal(self._kek, dek, aad("dek"))
```

`_seal` creates a random IV and calls AES-256-GCM from the `cryptography` library. No encryption algorithm was written from scratch. The associated data also names the purpose ("content", "name" or "dek"), so one encrypted part cannot be passed off as another.

**Uploads (`uploads.py`).** The file is read into memory and counted as it arrives. An upload that goes over the limit is stopped with a `413` error.

**Downloads (`api.py`).** The whole file is decrypted and checked before the first byte is sent. If any check fails, the only reply is a `403` error.

**Storage (`storage.py`).** Both backends offer the same four operations and receive only encrypted data. The metadata is written last, so an interrupted upload is never listed.

**Web security (`api.py`).** Responses carry a Content Security Policy that limits the dashboard to its own scripts and styles, and headers that prevent framing, content-type guessing and caching. The page inserts file names as plain text, so a file name cannot run code.

**Settings (`main.py`).** The app refuses to start without a valid 256-bit master key.

## Testing and results

All 45 automated tests pass, including 5 that run against a Google Cloud Storage emulator.

| Area | What is tested | Result |
|---|---|---|
| Round trip | Empty, 1-byte and 5 MB files come back identical, with non-English names | Pass |
| Confidentiality | Neither contents nor file names appear in storage | Pass |
| No plaintext on disk | A 5 MB upload never creates a temporary file | Pass |
| Keys and IVs | Correct sizes, and different for two uploads of the same file | Pass |
| Tampered file | Changed, shortened, extended or emptied ciphertext returns `403` | Pass |
| Tampered metadata | Changing any IV, tag, wrapped key, size, time or algorithm returns `403` | Pass |
| Swapped files | Exchanging two stored files returns `403` | Pass |
| Wrong master key | Returns `403` | Pass |
| Size limit | Exactly 50 MB is accepted, one byte more returns `413` | Pass |
| Bad requests | Malformed uploads and invalid ids are refused | Pass |

The dashboard was also checked in Chrome: upload, download, a blocked tampered file and a phone-sized screen. The Docker image was built and handled 50 MB uploads over HTTP/2.

**Latency**

Median of 10 runs with random data, on a 4-core 2.1 GHz Intel Xeon virtual machine. Storage and network time are not included.

| File size | Encryption | Decryption |
|---|---|---|
| 1 MB | 0.9 ms | 0.6 ms |
| 10 MB | 10.3 ms | 6.5 ms |
| 50 MB | 50.8 ms | 42.5 ms |

Time grows roughly in line with file size, at about 1 GB per second.

The app has not been deployed to a live Google Cloud project. The storage code was tested against the emulator only.

**Run the tests**

```bash
pip install -r requirements-dev.txt
python -m pytest
```

This runs 40 tests and skips the 5 bucket tests. To include those, start the emulator first (macOS or Linux):

```bash
docker run -d -p 4443:4443 fsouza/fake-gcs-server -scheme http -public-host localhost:4443
STORAGE_EMULATOR_HOST=http://localhost:4443 GOOGLE_CLOUD_PROJECT=test python -m pytest
```

## Findings

- **Tampering was always detected.** Every altered, shortened, extended or swapped file in the tests was refused, including changes to a single byte, and no file data was returned.
- **Strong encryption cost little time.** A 50 MB file took about 51 ms to encrypt and 43 ms to decrypt on the test machine.
- **Storage reveals little.** Neither file contents nor names appeared in the stored data. The size, upload time and number of files remain visible.
- **A framework default can undo a security goal.** With FastAPI's standard upload setting, the "no plaintext on disk" test failed. The app was safe only after that setting was changed.
- **Changed contents are noticed on download, not before.** The file list checks only the metadata, so a file with altered contents looks normal until someone downloads it.
- **Access control is now the weakest point.** The stored data is protected, but anyone who can reach the app can have files decrypted for them.

## Challenges

- **Hidden plaintext on disk.** FastAPI writes uploads over 1 MB to a temporary file, which would put plaintext on disk without any warning. The app uses the same parser with that behaviour turned off, and a test fails if it ever returns.
- **The 50 MB limit on Cloud Run.** Cloud Run refuses HTTP/1 requests over 32 MB. The app therefore runs on Hypercorn, which accepts the HTTP/2 connections that Cloud Run uses to lift that limit.
- **Protecting the metadata.** Encrypting only the contents would let someone swap two files or edit their details unnoticed. Including the id, size and time in every authentication tag closes that gap.
- **Not releasing unchecked data.** GCM confirms a file is intact only after processing all of it. The app finishes decryption in memory before it sends the first byte, which is one reason for the size limit.

## Limitations and future improvements

| Limitation today | Possible improvement |
|---|---|
| No user accounts: anyone who can reach the app can read every file | Add sign-in and per-user access |
| Changing the master key makes old files unreadable | Key rotation that re-wraps each data key without re-encrypting files |
| The master key is held in the server's memory | Wrap data keys inside Cloud KMS, so the master key never leaves it |
| The server sees plaintext while it works | Encrypt in the browser |
| Files are limited to 50 MB, because they are held in memory | Encrypt large files in separately authenticated chunks |
| Deleting a file, or restoring an old copy of the bucket, is not detected | Keep a signed log of stored files |
| Files cannot be deleted from the dashboard | Add delete, with an audit log |

## Conclusion

The app meets its objectives. Files are encrypted with their own keys before storage, plaintext stays off the server's disk, and every kind of tampering tested was detected and blocked. Encrypting a 50 MB file took about 51 ms on the test machine, so strong encryption added little delay. The main step before real use is adding user accounts.

## References

1. NIST, [SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
2. Google Cloud, [Envelope encryption](https://docs.cloud.google.com/kms/docs/envelope-encryption)
3. OWASP, [Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
4. Python Cryptographic Authority, [Authenticated encryption](https://cryptography.io/en/latest/hazmat/primitives/aead/)
5. FastAPI, [Request Files](https://fastapi.tiangolo.com/tutorial/request-files/)
6. Google Cloud, [Cloud Run quotas and limits](https://docs.cloud.google.com/run/quotas)
7. Google Cloud, [Using HTTP/2 for Cloud Run services](https://docs.cloud.google.com/run/docs/configuring/http2)
