
# AOV Bytes Tool
### Cryptographic Analysis and Codec for the `22 4A 67 00` Container Format

## Abstract

**AOV Bytes Tool** is an open-source command-line utility developed for the static analysis, decryption, and re-encryption of proprietary container files identified by the magic signature `22 4A 67 00`, as observed in *Arena of Valor* (*Liên Quân Mobile*) asset bundles.

The tool implements a filename-dependent key derivation mechanism, an AES-128-CBC encryption and decryption pipeline, and PKCS#7 padding validation to recover the original plaintext payload. Supported payloads may include structured XML configuration files and compiled IFix bytecode binaries.

The utility supports both single-file operations and recursive batch processing, preserving directory structures and providing optional cryptographic round-trip verification.

---

## 1. Ethical and Legal Disclaimer

This project is intended exclusively for **academic research, file-format documentation, interoperability analysis, and personal educational modification**.

It is not designed or intended for cheating, unauthorized access to online services, redistribution of copyrighted game assets, or any activity that violates the software vendor's Terms of Service.

Users are solely responsible for ensuring that their use of this software complies with applicable laws, regulations, and license agreements.

---

## 2. Technical Background and Format Specification

### 2.1. Binary Container Layout (`22 4A 67 00`)

Empirical analysis indicates that files containing this signature follow a binary structure consisting of an 8-byte unencrypted header followed by an AES-128-CBC ciphertext payload.

| Offset | Size | Data Type | Description |
|:---|:---|:---|:---|
| `0x00` | 4 bytes | `byte[4]` | Magic signature: `22 4A 67 00` |
| `0x04` | 4 bytes | `uint32_le` | Original plaintext payload length (L) |
| `0x08` | N bytes | `byte[N]` | AES-128-CBC encrypted payload |

The ciphertext length must satisfy the following condition:

\[
N \equiv 0 \pmod{16}
\]

Where:
- `N` represents the ciphertext length in bytes.
- `16` represents the AES block size in bytes.

### 2.2. Deterministic Key Derivation

The 16-byte AES key (K) is derived deterministically from the normalized filename stem (S).

#### Step 1: Filename Normalization

The filename is normalized using the following rules:

1. Remove the trailing `.bytes` suffix if present.
2. Remove the final file extension.
3. Convert all remaining characters to uppercase.

Examples:

| Original Filename | Normalized Stem |
|:---|:---|
| `Menu.xml` | `MENU` |
| `HeroSkin_2.bytes` | `HEROSKIN_2` |
| `Menu.xml.bytes` | `MENU` |

#### Step 2: Polynomial Rolling Hash

A 32-bit polynomial rolling hash is calculated from the normalized filename stem.

The initial hash value is:

\[
h_0 = 0
\]

For each character \(c_i\), the hash is updated using:

\[
h_i = (31 \cdot h_{i-1} + \operatorname{ord}(c_i)) \bmod 2^{32}
\]

Where:

- \(h_i\) is the hash value after processing character \(i\).
- \(h_{i-1}\) is the previous hash value.
- \(c_i\) is the current character.
- \(\operatorname{ord}(c_i)\) represents the character's numerical code.
- \(2^{32}\) defines the 32-bit unsigned integer range.

#### Step 3: Key Mixing

The calculated hash is combined with a fixed 16-byte base key (B):

```text
B = 99 64 b1 b0 6b 03 8d 7f b7 7d b6 a7 54 90 8b 73
```

The resulting 16-byte value is used as the AES-128 key.

**Note:** The exact key-mixing operation must follow the implementation in the source code.

### 2.3. Encryption and Decryption

The container uses AES-128-CBC (Advanced Encryption Standard with a 128-bit key in Cipher Block Chaining mode).

The processing pipeline consists of:

1. Reading and validating the 8-byte container header.
2. Extracting the original payload length.
3. Deriving the AES key from the filename.
4. Processing the ciphertext using AES-128-CBC.
5. Validating and removing PKCS#7 padding.
6. Recovering the original plaintext payload.

The reverse process is used to encrypt plaintext data and reconstruct the container format.

### 2.4. PKCS#7 Padding

Because AES operates on fixed-size 16-byte blocks, PKCS#7 padding is applied when the plaintext length is not aligned with the block size.

During decryption, the padding is validated and removed to recover the original data.

The recovered payload length can then be checked against the length recorded in the container header.

---

## 3. Core Features

### 3.1. Single-File Processing

Supports encryption and decryption of individual container files.

### 3.2. Recursive Batch Processing

Processes multiple files within a directory tree without requiring manual file selection.

### 3.3. Directory Structure Preservation

Maintains the original directory hierarchy when processing files in batch mode.

### 3.4. Cryptographic Round-Trip Verification

Provides optional verification by comparing the original plaintext with the data recovered after an encryption-decryption cycle.

### 3.5. File Format Validation

Checks the container signature, ciphertext alignment, payload length, and padding validity during processing.

---

## 4. Supported Data and Compatibility

The tool is designed to process files using the identified `22 4A 67 00` container format.

Potential plaintext payloads include:

- XML configuration files.
- Game resource metadata.
- Compiled IFix bytecode binaries.
- Other binary or structured data stored in the same container format.

Compatibility depends on the container structure and key derivation mechanism used by the corresponding game version.

---

## 5. Installation

Clone the repository:

```bash
git clone <repository-url>
```

Navigate to the project directory:

```bash
cd aov-bytes-tool
```

Install the required dependencies according to the project's implementation.

---

## 6. Usage

Refer to the command-line interface and source code for the available commands and supported arguments.

Typical operations include:

- Encrypting a plaintext file.
- Decrypting a container file.
- Processing an entire directory recursively.
- Verifying encryption-decryption consistency.

---

## 7. Technical Limitations

Several limitations should be considered:

- **Filename Dependency:** Key derivation depends on the normalized filename. Using an incorrect filename may produce an invalid decryption result.
- **Format Compatibility:** The documented structure is based on empirical analysis and may not cover every version of the game's asset format.
- **Padding Validation:** Valid PKCS#7 padding alone does not guarantee that the decrypted content is correct.
- **Proprietary Format:** Changes to the game's encryption or container implementation may require updates to the tool.

---

## 8. Security and Research Considerations

This project documents and analyzes an observed proprietary file format for educational and interoperability purposes.

AES-128-CBC provides block encryption but does not inherently provide data integrity or authenticity. Therefore, successful decryption should not be interpreted as proof that the original file has not been modified.

The tool should be used only with files that the user is legally authorized to analyze or modify.

---

## 9. License

Specify the applicable open-source license in the repository's `LICENSE` file.

---

**Project:** AOV Bytes Tool  
**Target Format:** `22 4A 67 00`  
**Encryption:** AES-128-CBC  
**Padding:** PKCS#7  
**Primary Purpose:** File-format research and interoperability analysis
