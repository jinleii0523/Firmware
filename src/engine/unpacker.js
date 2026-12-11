import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const MAX_UNPACKED_TOTAL_BYTES = 64 * 1024 * 1024; // 64 MB bomb guard
const MAX_RECURSION_DEPTH = 4;

/**
 * Compute Shannon entropy (0.0 .. 8.0 bits/byte) for a Buffer.
 */
export function computeShannonEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

/**
 * Sliding-window entropy profile for firmware visualization & encrypted/compressed boundary detection.
 */
export function computeEntropyProfile(buf, slices = 32) {
  if (!buf || buf.length === 0) return [];
  const step = Math.max(1, Math.floor(buf.length / slices));
  const profile = [];
  for (let offset = 0; offset < buf.length && profile.length < slices; offset += step) {
    const end = Math.min(buf.length, offset + step);
    const slice = buf.subarray(offset, end);
    profile.push({
      offset,
      hex_offset: `0x${offset.toString(16)}`,
      size: slice.length,
      entropy: computeShannonEntropy(slice),
    });
  }
  return profile;
}

/**
 * Scan raw firmware buffer for known container and embedded filesystem signatures.
 */
export function scanFirmwareSignatures(buf) {
  const hits = [];

  // Check header magics
  if (buf.length >= 64 && buf.readUInt32BE(0) === 0x27051956) {
    const size = buf.readUInt32BE(12);
    const name = buf.subarray(32, 64).toString('ascii').replace(/\0.*$/, '');
    hits.push({ type: 'uImage', offset: 0, payloadOffset: 64, declaredSize: size, label: name || 'U-Boot uImage' });
  }

  if (buf.length >= 28 && buf.subarray(0, 4).toString('ascii') === 'HDR0') {
    const len = buf.readUInt32LE(4);
    hits.push({ type: 'TRX', offset: 0, payloadOffset: 28, declaredSize: len, label: 'Broadcom TRX Header' });
  }

  if (buf.length >= 16 && buf.subarray(0, 4).toString('ascii') === 'FWX1') {
    const payloadOffset = buf.readUInt32BE(8);
    hits.push({ type: 'VendorContainer', offset: 0, payloadOffset, label: 'Vendor Firmware Envelope (FWX1)' });
  }

  // Scan buffer for embedded filesystem & compression magics
  for (let i = 0; i < buf.length - 8; i++) {
    const b0 = buf[i];
    const b1 = buf[i + 1];
    const b2 = buf[i + 2];
    const b3 = buf[i + 3];

    // SquashFS LE ('hsqs') or BE ('sqsh')
    if (
      (b0 === 0x68 && b1 === 0x73 && b2 === 0x71 && b3 === 0x73) ||
      (b0 === 0x73 && b1 === 0x71 && b2 === 0x73 && b3 === 0x68)
    ) {
      hits.push({ type: 'SquashFS', offset: i, endian: b0 === 0x68 ? 'little' : 'big' });
      i += 63;
      continue;
    }

    // CramFS LE (0x28cd3d45) or BE (0x453dcd28)
    if (
      (b0 === 0x45 && b1 === 0x3d && b2 === 0xcd && b3 === 0x28) ||
      (b0 === 0x28 && b1 === 0xcd && b2 === 0x3d && b3 === 0x45)
    ) {
      hits.push({ type: 'CramFS', offset: i, endian: b0 === 0x45 ? 'little' : 'big' });
      i += 63;
      continue;
    }

    // UBIFS node magic (0x06101831 LE -> 31 18 10 06)
    if (b0 === 0x31 && b1 === 0x18 && b2 === 0x10 && b3 === 0x06) {
      hits.push({ type: 'UBIFS', offset: i });
      i += 63;
      continue;
    }

    // JFFS2 node magic (0x1985 -> 85 19 or 19 85) followed by nodetype e001 / e002
    if ((b0 === 0x85 && b1 === 0x19 && b2 === 0x01 && b3 === 0xe0) ||
        (b0 === 0x19 && b1 === 0x85 && b2 === 0xe0 && b3 === 0x01)) {
      hits.push({ type: 'JFFS2', offset: i });
      i += 63;
      continue;
    }

    // gzip header (1f 8b 08)
    if (b0 === 0x1f && b1 === 0x8b && b2 === 0x08) {
      hits.push({ type: 'gzip', offset: i });
      i += 15;
      continue;
    }

    // zstd frame magic (28 b5 2f fd)
    if (b0 === 0x28 && b1 === 0xb5 && b2 === 0x2f && b3 === 0xfd) {
      hits.push({ type: 'zstd', offset: i });
      i += 15;
      continue;
    }

    // cpio newc ('070701' or '070702')
    if (b0 === 0x30 && b1 === 0x37 && b2 === 0x30 && b3 === 0x37 && buf[i + 4] === 0x30 && (buf[i + 5] === 0x31 || buf[i + 5] === 0x32)) {
      hits.push({ type: 'cpio', offset: i });
      i += 109;
      continue;
    }

    // POSIX tar ustar at offset +257
    if (i >= 257 && b0 === 0x75 && b1 === 0x73 && b2 === 0x74 && b3 === 0x61 && buf[i + 4] === 0x72) {
      hits.push({ type: 'tar', offset: i - 257 });
      i += 255;
      continue;
    }

    // ext2/ext3/ext4 superblock magic 0xEF53 at +0x438 (1080)
    if (i >= 1080 && b0 === 0x53 && b1 === 0xef && buf.length > i + 8) {
      // Heuristic check for ext superblock sanity (s_log_block_size <= 6 at -32 from magic)
      const logBlock = buf.readUInt32LE(i - 32);
      if (logBlock <= 6) {
        hits.push({ type: 'ext4', offset: i - 1080 });
      }
    }
  }

  return hits;
}

function safeJoinRootfs(rootfsDir, memberPath) {
  const cleaned = String(memberPath || '')
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..')
    .join('/');
  const resolved = path.resolve(rootfsDir, cleaned);
  const rootResolved = path.resolve(rootfsDir);
  if (!resolved.startsWith(rootResolved)) {
    throw new Error(`Path traversal blocked: ${memberPath}`);
  }
  return { absPath: resolved, relPath: '/' + cleaned };
}

/**
 * Parse and extract cpio newc/crc archive ("070701" / "070702").
 */
export function extractCpioNewc(buf, startOffset = 0, rootfsDir, totalBudget) {
  const entries = [];
  let offset = startOffset;

  while (offset + 110 <= buf.length) {
    const magic = buf.subarray(offset, offset + 6).toString('ascii');
    if (magic !== '070701' && magic !== '070702') break;

    const hexField = (pos) => parseInt(buf.subarray(offset + pos, offset + pos + 8).toString('ascii'), 16) || 0;
    const mode = hexField(14);
    const filesize = hexField(54);
    const namesize = hexField(94);

    const nameStart = offset + 110;
    const nameEnd = nameStart + namesize;
    if (nameEnd > buf.length) break;

    const rawName = buf.subarray(nameStart, nameEnd).toString('utf8').replace(/\0+$/, '');
    const headerPlusNameAligned = Math.ceil((110 + namesize) / 4) * 4;
    const dataStart = offset + headerPlusNameAligned;
    const dataEnd = dataStart + filesize;
    if (dataEnd > buf.length) break;

    if (rawName === 'TRAILER!!!') {
      break;
    }

    totalBudget.bytes += filesize;
    if (totalBudget.bytes > MAX_UNPACKED_TOTAL_BYTES) {
      throw new Error('Extraction quota exceeded (possible decompression bomb)');
    }

    const fileData = buf.subarray(dataStart, dataEnd);
    const { absPath, relPath } = safeJoinRootfs(rootfsDir, rawName);
    const fileTypeMask = mode & 0o170000;
    const permOctal = (mode & 0o7777).toString(8).padStart(4, '0');

    if (fileTypeMask === 0o040000) {
      fs.mkdirSync(absPath, { recursive: true });
      entries.push({ path: relPath, type: 'dir', size: 0, permissions: permOctal, data: null });
    } else if (fileTypeMask === 0o120000) {
      const target = fileData.toString('utf8');
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      // Write symlink metadata marker if Windows lacks symlink privs, or create symlink safely
      entries.push({ path: relPath, type: 'symlink', size: fileData.length, permissions: permOctal, symlink_target: target, data: fileData });
    } else {
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      fs.writeFileSync(absPath, fileData);
      entries.push({ path: relPath, type: 'file', size: filesize, permissions: permOctal, data: fileData });
    }

    const dataAligned = Math.ceil(filesize / 4) * 4;
    offset = dataStart + dataAligned;
  }

  return entries;
}

/**
 * Parse and extract POSIX tar archive.
 */
export function extractTarArchive(buf, startOffset = 0, rootfsDir, totalBudget) {
  const entries = [];
  let offset = startOffset;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const magic = header.subarray(257, 262).toString('ascii');
    if (magic !== 'ustar') break;

    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = prefix ? `${prefix}/${rawName}` : rawName;
    const modeStr = header.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim();
    const sizeStr = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const typeFlag = String.fromCharCode(header[156] || 48);
    const size = parseInt(sizeStr || '0', 8) || 0;
    const permOctal = (parseInt(modeStr || '644', 8) & 0o7777).toString(8).padStart(4, '0');

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > buf.length) break;

    totalBudget.bytes += size;
    if (totalBudget.bytes > MAX_UNPACKED_TOTAL_BYTES) {
      throw new Error('Extraction quota exceeded (tar)');
    }

    const { absPath, relPath } = safeJoinRootfs(rootfsDir, fullName);
    const fileData = buf.subarray(dataStart, dataEnd);

    if (typeFlag === '5') {
      fs.mkdirSync(absPath, { recursive: true });
      entries.push({ path: relPath, type: 'dir', size: 0, permissions: permOctal, data: null });
    } else if (typeFlag === '2') {
      const target = header.subarray(157, 257).toString('utf8').replace(/\0.*$/, '');
      entries.push({ path: relPath, type: 'symlink', size: 0, permissions: permOctal, symlink_target: target, data: null });
    } else if (typeFlag === '0' || typeFlag === '\0') {
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      fs.writeFileSync(absPath, fileData);
      entries.push({ path: relPath, type: 'file', size, permissions: permOctal, data: fileData });
    }

    offset = dataStart + Math.ceil(size / 512) * 512;
  }

  return entries;
}

/**
 * Parse SquashFS superblock metadata and check for an embedded cpio/tar payload (e.g. hybrid/initramfs or SquashFS table).
 */
function parseSquashFsHeader(buf, offset, endian) {
  if (offset + 96 > buf.length) return null;
  const readU32 = (pos) => (endian === 'little' ? buf.readUInt32LE(offset + pos) : buf.readUInt32BE(offset + pos));
  const readU16 = (pos) => (endian === 'little' ? buf.readUInt16LE(offset + pos) : buf.readUInt16BE(offset + pos));
  const inodeCount = readU32(4);
  const blockSize = readU32(12);
  const compressionId = readU16(20);
  const verMajor = readU16(28);
  const verMinor = readU16(30);
  const bytesUsed = Number(endian === 'little' ? buf.readBigUInt64LE(offset + 40) : buf.readBigUInt64BE(offset + 40));
  const compNames = { 1: 'gzip', 2: 'lzma', 3: 'lzo', 4: 'xz', 5: 'lz4', 6: 'zstd' };
  return {
    filesystem: 'SquashFS',
    version: `${verMajor}.${verMinor}`,
    endian,
    inode_count: inodeCount,
    block_size: blockSize,
    compression: compNames[compressionId] || `id:${compressionId}`,
    bytes_used: bytesUsed,
  };
}

/**
 * Recursive multi-stage firmware unpacker (FR-1.1, FR-1.2).
 */
export function unpackFirmwareBuffer(rawBuffer, rootfsDir, filename = 'firmware.bin') {
  fs.mkdirSync(rootfsDir, { recursive: true });

  const containerFormats = new Set();
  const detectedFilesystems = new Set();
  const squashfsMetadata = [];
  const extractedEntriesMap = new Map();
  const totalBudget = { bytes: 0 };

  const entropyProfile = computeEntropyProfile(rawBuffer, 32);
  const overallEntropy = computeShannonEntropy(rawBuffer);

  function walkBuffer(buf, depth = 0) {
    if (depth > MAX_RECURSION_DEPTH || !buf || buf.length < 16) return;

    const sigs = scanFirmwareSignatures(buf);
    for (const sig of sigs) {
      if (['uImage', 'TRX', 'VendorContainer', 'gzip', 'zstd'].includes(sig.type)) {
        containerFormats.add(sig.type);
      }
      if (['SquashFS', 'CramFS', 'UBIFS', 'JFFS2', 'cpio', 'tar', 'ext4'].includes(sig.type)) {
        detectedFilesystems.add(sig.type);
      }

      if (sig.type === 'SquashFS') {
        const meta = parseSquashFsHeader(buf, sig.offset, sig.endian);
        if (meta) squashfsMetadata.push(meta);
        // Check right after the 96-byte SquashFS superblock for an embedded compressed/archive stream
        const afterSb = buf.subarray(sig.offset + 96);
        if (afterSb.length > 32) {
          walkBuffer(afterSb, depth + 1);
        }
      } else if (sig.type === 'uImage' || sig.type === 'TRX' || sig.type === 'VendorContainer') {
        walkBuffer(buf.subarray(sig.payloadOffset), depth + 1);
      } else if (sig.type === 'gzip') {
        try {
          const decompressed = zlib.gunzipSync(buf.subarray(sig.offset), {
            maxOutputLength: MAX_UNPACKED_TOTAL_BYTES,
          });
          walkBuffer(decompressed, depth + 1);
        } catch {
          // Ignore false-positive gzip magic inside random/compressed data
        }
      } else if (sig.type === 'zstd') {
        try {
          if (typeof zlib.zstdDecompressSync === 'function') {
            const decompressed = zlib.zstdDecompressSync(buf.subarray(sig.offset));
            walkBuffer(decompressed, depth + 1);
          }
        } catch {
          // Ignore non-zstd false positive
        }
      } else if (sig.type === 'cpio') {
        const items = extractCpioNewc(buf, sig.offset, rootfsDir, totalBudget);
        for (const item of items) {
          extractedEntriesMap.set(item.path, item);
        }
      } else if (sig.type === 'tar') {
        const items = extractTarArchive(buf, sig.offset, rootfsDir, totalBudget);
        for (const item of items) {
          extractedEntriesMap.set(item.path, item);
        }
      }
    }
  }

  walkBuffer(rawBuffer, 0);

  // Build normalized file inventory with SHA-256, entropy, ELF detection
  const inventory = [];
  for (const item of extractedEntriesMap.values()) {
    let sha256 = null;
    let entropy = 0;
    let isElf = false;
    let elfArch = null;

    if (item.type === 'file' && item.data) {
      sha256 = crypto.createHash('sha256').update(item.data).digest('hex');
      entropy = computeShannonEntropy(item.data);
      if (
        item.data.length >= 20 &&
        item.data[0] === 0x7f &&
        item.data[1] === 0x45 &&
        item.data[2] === 0x4c &&
        item.data[3] === 0x46
      ) {
        isElf = true;
        const endian = item.data[5] === 2 ? 'BE' : 'LE';
        const eMachine = endian === 'LE' ? item.data.readUInt16LE(18) : item.data.readUInt16BE(18);
        if (eMachine === 8) elfArch = endian === 'LE' ? 'MIPSEL' : 'MIPS';
        else if (eMachine === 40) elfArch = 'ARM32';
        else if (eMachine === 183) elfArch = 'ARM64';
        else if (eMachine === 62) elfArch = 'x86_64';
      }
    }

    inventory.push({
      path: item.path,
      type: item.type,
      size: item.size,
      sha256,
      permissions: item.permissions,
      entropy,
      is_elf: isElf,
      architecture: elfArch,
      symlink_target: item.symlink_target || null,
      abs_path: item.type === 'file' ? safeJoinRootfs(rootfsDir, item.path).absPath : null,
    });
  }

  inventory.sort((a, b) => a.path.localeCompare(b.path));

  const primaryContainer =
    containerFormats.size > 0
      ? Array.from(containerFormats).join('+')
      : detectedFilesystems.size > 0
        ? Array.from(detectedFilesystems)[0]
        : 'raw/unknown';

  const unpackSuccess = inventory.length > 0;

  return {
    filename,
    size_bytes: rawBuffer.length,
    sha256: crypto.createHash('sha256').update(rawBuffer).digest('hex'),
    overall_entropy: overallEntropy,
    entropy_profile: entropyProfile,
    container_format: primaryContainer,
    detected_filesystems: Array.from(detectedFilesystems),
    squashfs_metadata: squashfsMetadata,
    unpack_success: unpackSuccess,
    unpack_rate: unpackSuccess ? 1.0 : 0.0,
    total_files: inventory.length,
    elf_count: inventory.filter((f) => f.is_elf).length,
    inventory,
  };
}
