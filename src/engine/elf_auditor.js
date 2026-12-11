/**
 * Real ELF32 / ELF64 Static Parser & Hardening Auditor (FR-1.3, FR-1.4, FR-1.5).
 * Supports Little-Endian & Big-Endian across ARM32, ARM64, MIPS, MIPSEL, and x86_64.
 */

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_INTERP = 3;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_RELRO = 0x6474e552;

const PF_X = 0x1;
const PF_W = 0x2;

const ET_EXEC = 2;
const ET_DYN = 3;

const DT_NULL = 0;
const DT_NEEDED = 1;
const DT_STRTAB = 5;
const DT_SYMTAB = 6;
const DT_BIND_NOW = 24;
const DT_FLAGS = 30;
const DT_FLAGS_1 = 0x6ffffffb;

const DF_BIND_NOW = 0x8;
const DF_1_NOW = 0x1;
const DF_1_PIE = 0x08000000;

const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_DYNAMIC = 6;
const SHT_DYNSYM = 11;

export const BANNED_OR_DANGEROUS_FUNCTIONS = new Set([
  'strcpy',
  'strcat',
  'sprintf',
  'vsprintf',
  'gets',
  'scanf',
  'sscanf',
  'memcpy',
  'strncpy',
  'system',
  'popen',
  'execve',
  'execl',
  'printf',
  'fprintf',
]);

function mapMachineToArch(eMachine, endianness) {
  switch (eMachine) {
    case 8:
      return endianness === 'little' ? 'MIPSEL' : 'MIPS';
    case 40:
      return 'ARM32';
    case 183:
      return 'ARM64';
    case 62:
      return 'x86_64';
    case 3:
      return 'x86_64';
    default:
      return 'MIPS';
  }
}

function readU16(buf, off, le) {
  return le ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
}
function readU32(buf, off, le) {
  return le ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
}
function readU64(buf, off, le) {
  return Number(le ? buf.readBigUInt64LE(off) : buf.readBigUInt64BE(off));
}

function readCString(buf, off) {
  if (off < 0 || off >= buf.length) return '';
  let end = off;
  while (end < buf.length && buf[end] !== 0) end++;
  return buf.subarray(off, end).toString('utf8');
}

export function parseElfBinary(buf, binaryPath = '/unknown') {
  if (!buf || buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    return null;
  }

  const eiClass = buf[4]; // 1 = 32-bit, 2 = 64-bit
  const eiData = buf[5]; // 1 = LE, 2 = BE
  if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) return null;

  const is64 = eiClass === 2;
  const le = eiData === 1;
  const bits = is64 ? 64 : 32;
  const endianness = le ? 'little' : 'big';

  if (is64 && buf.length < 64) return null;

  const eType = readU16(buf, 16, le);
  const eMachine = readU16(buf, 18, le);
  const architecture = mapMachineToArch(eMachine, endianness);
  const entryPoint = is64 ? readU64(buf, 24, le) : readU32(buf, 24, le);

  const phOff = is64 ? readU64(buf, 32, le) : readU32(buf, 28, le);
  const shOff = is64 ? readU64(buf, 40, le) : readU32(buf, 32, le);
  const phEntSize = readU16(buf, is64 ? 54 : 42, le);
  const phNum = readU16(buf, is64 ? 56 : 44, le);
  const shEntSize = readU16(buf, is64 ? 58 : 46, le);
  const shNum = readU16(buf, is64 ? 60 : 48, le);
  const shStrNdx = readU16(buf, is64 ? 62 : 50, le);

  // Program headers
  const phdrs = [];
  for (let i = 0; i < phNum; i++) {
    const off = phOff + i * phEntSize;
    if (off + phEntSize > buf.length) break;
    if (is64) {
      phdrs.push({
        p_type: readU32(buf, off, le),
        p_flags: readU32(buf, off + 4, le),
        p_offset: readU64(buf, off + 8, le),
        p_vaddr: readU64(buf, off + 16, le),
        p_filesz: readU64(buf, off + 32, le),
        p_memsz: readU64(buf, off + 40, le),
      });
    } else {
      phdrs.push({
        p_type: readU32(buf, off, le),
        p_offset: readU32(buf, off + 4, le),
        p_vaddr: readU32(buf, off + 8, le),
        p_filesz: readU32(buf, off + 16, le),
        p_memsz: readU32(buf, off + 20, le),
        p_flags: readU32(buf, off + 24, le),
      });
    }
  }

  // Section headers
  const shdrs = [];
  for (let i = 0; i < shNum; i++) {
    const off = shOff + i * shEntSize;
    if (off + shEntSize > buf.length) break;
    if (is64) {
      shdrs.push({
        sh_name_off: readU32(buf, off, le),
        sh_type: readU32(buf, off + 4, le),
        sh_flags: readU64(buf, off + 8, le),
        sh_addr: readU64(buf, off + 16, le),
        sh_offset: readU64(buf, off + 24, le),
        sh_size: readU64(buf, off + 32, le),
        sh_link: readU32(buf, off + 40, le),
        sh_entsize: readU64(buf, off + 56, le),
      });
    } else {
      shdrs.push({
        sh_name_off: readU32(buf, off, le),
        sh_type: readU32(buf, off + 4, le),
        sh_flags: readU32(buf, off + 8, le),
        sh_addr: readU32(buf, off + 12, le),
        sh_offset: readU32(buf, off + 16, le),
        sh_size: readU32(buf, off + 20, le),
        sh_link: readU32(buf, off + 24, le),
        sh_entsize: readU32(buf, off + 36, le),
      });
    }
  }

  const shStrSec = shStrNdx < shdrs.length ? shdrs[shStrNdx] : null;
  for (const s of shdrs) {
    s.name = shStrSec ? readCString(buf, shStrSec.sh_offset + s.sh_name_off) : '';
  }

  const sectionByName = new Map(shdrs.map((s) => [s.name, s]));

  // Parse .dynamic entries
  let hasBindNow = false;
  let hasPieFlag = false;
  const neededLibraries = [];
  const dynSec = shdrs.find((s) => s.sh_type === SHT_DYNAMIC) || null;
  const dynStrSec = sectionByName.get('.dynstr') || (dynSec && shdrs[dynSec.sh_link]) || null;

  const parseDynamicAt = (dynOff, dynSize) => {
    const entrySize = is64 ? 16 : 8;
    for (let pos = 0; pos + entrySize <= dynSize; pos += entrySize) {
      const off = dynOff + pos;
      if (off + entrySize > buf.length) break;
      const tag = is64 ? readU64(buf, off, le) : readU32(buf, off, le);
      const val = is64 ? readU64(buf, off + (is64 ? 8 : 4), le) : readU32(buf, off + 4, le);
      if (tag === DT_NULL) break;
      if (tag === DT_BIND_NOW) hasBindNow = true;
      if (tag === DT_FLAGS && (val & DF_BIND_NOW) !== 0) hasBindNow = true;
      if (tag === DT_FLAGS_1) {
        if ((val & DF_1_NOW) !== 0) hasBindNow = true;
        if ((val & DF_1_PIE) !== 0) hasPieFlag = true;
      }
      if (tag === DT_NEEDED && dynStrSec) {
        const lib = readCString(buf, dynStrSec.sh_offset + val);
        if (lib) neededLibraries.push(lib);
      }
    }
  };

  if (dynSec) {
    parseDynamicAt(dynSec.sh_offset, dynSec.sh_size);
  } else {
    const dynPh = phdrs.find((p) => p.p_type === PT_DYNAMIC);
    if (dynPh) parseDynamicAt(dynPh.p_offset, dynPh.p_filesz);
  }

  // Parse symbol tables (.dynsym + .symtab)
  const symbols = [];
  const dynsymSec = shdrs.find((s) => s.sh_type === SHT_DYNSYM);
  const symtabSec = shdrs.find((s) => s.sh_type === SHT_SYMTAB);

  const readSymTable = (symSec) => {
    if (!symSec) return;
    const strSec = shdrs[symSec.sh_link];
    if (!strSec) return;
    const entSize = symSec.sh_entsize || (is64 ? 24 : 16);
    for (let pos = 0; pos + entSize <= symSec.sh_size; pos += entSize) {
      const off = symSec.sh_offset + pos;
      if (off + entSize > buf.length) break;
      const nameOff = readU32(buf, off, le);
      const name = readCString(buf, strSec.sh_offset + nameOff);
      const stInfo = is64 ? buf[off + 4] : buf[off + 12];
      const stShndx = is64 ? readU16(buf, off + 6, le) : readU16(buf, off + 14, le);
      const stValue = is64 ? readU64(buf, off + 8, le) : readU32(buf, off + 4, le);
      const stSize = is64 ? readU64(buf, off + 16, le) : readU32(buf, off + 8, le);
      if (name) {
        symbols.push({
          name,
          type: stInfo & 0xf, // 2 = STT_FUNC
          bind: stInfo >> 4,
          defined: stShndx !== 0,
          addr: stValue,
          size: stSize,
        });
      }
    }
  };

  readSymTable(dynsymSec);
  readSymTable(symtabSec);

  const uniqueSymbolNames = Array.from(new Set(symbols.map((s) => s.name)));

  // Mitigations (checksec logic)
  const gnuStack = phdrs.find((p) => p.p_type === PT_GNU_STACK);
  const nx = gnuStack ? (gnuStack.p_flags & PF_X) === 0 : false;

  const hasInterp = phdrs.some((p) => p.p_type === PT_INTERP);
  const pie = eType === ET_DYN && (hasInterp || hasPieFlag || binaryPath.endsWith('.so'));

  const hasRelroPh = phdrs.some((p) => p.p_type === PT_GNU_RELRO);
  const relro = hasRelroPh ? (hasBindNow ? 'full' : 'partial') : 'none';

  const stack_canary = uniqueSymbolNames.some(
    (s) => s === '__stack_chk_fail' || s === '__stack_chk_guard'
  );
  const fortify = uniqueSymbolNames.some((s) => s.endsWith('_chk') && s !== '__stack_chk_fail');
  const stripped = !symtabSec;

  const rwxSegments = phdrs.filter(
    (p) => p.p_type === PT_LOAD && (p.p_flags & (PF_W | PF_X)) === (PF_W | PF_X)
  ).length;

  const bannedFunctions = uniqueSymbolNames.filter((s) => BANNED_OR_DANGEROUS_FUNCTIONS.has(s));

  // Risk Score calculation (0..100)
  let riskScore = 0;
  if (!nx) riskScore += 22;
  if (!pie && eType === ET_EXEC) riskScore += 18;
  if (relro === 'none') riskScore += 15;
  else if (relro === 'partial') riskScore += 8;
  if (!stack_canary) riskScore += 18;
  if (!fortify) riskScore += 7;
  if (rwxSegments > 0) riskScore += 15;
  riskScore += Math.min(20, bannedFunctions.length * 4);
  riskScore = Math.min(100, riskScore);

  // Extract printable strings from .rodata / .data for secret/crypto/sink correlation
  const rodataSec = sectionByName.get('.rodata');
  const textSec = sectionByName.get('.text');

  return {
    path: binaryPath,
    architecture,
    endianness,
    bits,
    elf_type: eType === ET_DYN ? 'ET_DYN' : eType === ET_EXEC ? 'ET_EXEC' : `ET_${eType}`,
    entry_point: `0x${entryPoint.toString(16).padStart(bits === 64 ? 12 : 8, '0')}`,
    nx,
    pie,
    relro,
    stack_canary,
    fortify,
    stripped,
    rwx_segments: rwxSegments,
    needed_libraries: neededLibraries,
    banned_functions: bannedFunctions,
    imports: uniqueSymbolNames,
    symbols,
    risk_score: riskScore,
    sections: {
      text: textSec
        ? {
            vaddr: textSec.sh_addr,
            offset: textSec.sh_offset,
            size: textSec.sh_size,
            bytes: buf.subarray(textSec.sh_offset, textSec.sh_offset + textSec.sh_size),
          }
        : null,
      rodata: rodataSec
        ? {
            vaddr: rodataSec.sh_addr,
            offset: rodataSec.sh_offset,
            size: rodataSec.sh_size,
            bytes: buf.subarray(rodataSec.sh_offset, rodataSec.sh_offset + rodataSec.sh_size),
          }
        : null,
    },
  };
}
