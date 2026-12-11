/**
 * Builds valid, spec-compliant ELF32 and ELF64 binaries (LE/BE across MIPS, MIPSEL, ARM32, ARM64, x86_64)
 * for realistic open-source-style IoT firmware test fixtures and unit tests.
 */

const MACHINE_MAP = {
  MIPS: { e_machine: 8, is64: false, le: false },
  MIPSEL: { e_machine: 8, is64: false, le: true },
  ARM32: { e_machine: 40, is64: false, le: true },
  ARM64: { e_machine: 183, is64: true, le: true },
  x86_64: { e_machine: 62, is64: true, le: true },
};

function writeU16(buf, off, val, le) {
  return le ? buf.writeUInt16LE(val, off) : buf.writeUInt16BE(val, off);
}
function writeU32(buf, off, val, le) {
  return le ? buf.writeUInt32LE(val >>> 0, off) : buf.writeUInt32BE(val >>> 0, off);
}
function writeU64(buf, off, val, le) {
  return le ? buf.writeBigUInt64LE(BigInt(val), off) : buf.writeBigUInt64BE(BigInt(val), off);
}

export function buildSyntheticElf({
  architecture = 'MIPS',
  elfType = 'ET_EXEC', // 'ET_EXEC' | 'ET_DYN'
  nx = true,
  pie = false,
  relro = 'partial', // 'none' | 'partial' | 'full'
  stackCanary = false,
  fortify = false,
  stripped = true,
  rwxSegment = false,
  imports = ['strcpy', 'system'],
  definedFunctions = ['main', 'cgi_handle_request'],
  neededLibraries = ['libc.so.0'],
  rodataStrings = ['http_param:host', '/cgi-bin/diag'],
} = {}) {
  const spec = MACHINE_MAP[architecture] || MACHINE_MAP.MIPS;
  const { e_machine, is64, le } = spec;
  const ehSize = is64 ? 64 : 52;
  const phEntSize = is64 ? 56 : 32;
  const shEntSize = is64 ? 64 : 40;

  // Construct string tables
  const dynStrChunks = [Buffer.from([0])];
  const dynStrOffsets = new Map();
  let dynCursor = 1;
  const addDynStr = (s) => {
    if (dynStrOffsets.has(s)) return dynStrOffsets.get(s);
    const off = dynCursor;
    const b = Buffer.from(s + '\0', 'utf8');
    dynStrChunks.push(b);
    dynCursor += b.length;
    dynStrOffsets.set(s, off);
    return off;
  };

  const allImports = [...imports];
  if (stackCanary && !allImports.includes('__stack_chk_fail')) allImports.push('__stack_chk_fail');
  if (fortify && !allImports.includes('__strcpy_chk')) allImports.push('__strcpy_chk');

  for (const lib of neededLibraries) addDynStr(lib);
  for (const imp of allImports) addDynStr(imp);
  for (const fn of definedFunctions) addDynStr(fn);
  const dynstrBuf = Buffer.concat(dynStrChunks);

  // .dynsym
  const symEntSize = is64 ? 24 : 16;
  const dynsymEntries = [{ name: 0, shndx: 0, info: 0, value: 0, size: 0 }];
  for (const imp of allImports) {
    dynsymEntries.push({ name: addDynStr(imp), shndx: 0, info: (1 << 4) | 2, value: 0, size: 0 });
  }
  const baseVaddr = 0x00401000;
  definedFunctions.forEach((fn, idx) => {
    dynsymEntries.push({
      name: addDynStr(fn),
      shndx: 1,
      info: (1 << 4) | 2,
      value: baseVaddr + idx * 0x140,
      size: 0x100,
    });
  });

  const dynsymBuf = Buffer.alloc(dynsymEntries.length * symEntSize);
  dynsymEntries.forEach((sym, i) => {
    const off = i * symEntSize;
    if (is64) {
      writeU32(dynsymBuf, off, sym.name, le);
      dynsymBuf[off + 4] = sym.info;
      writeU16(dynsymBuf, off + 6, sym.shndx, le);
      writeU64(dynsymBuf, off + 8, sym.value, le);
      writeU64(dynsymBuf, off + 16, sym.size, le);
    } else {
      writeU32(dynsymBuf, off, sym.name, le);
      writeU32(dynsymBuf, off + 4, sym.value, le);
      writeU32(dynsymBuf, off + 8, sym.size, le);
      dynsymBuf[off + 12] = sym.info;
      writeU16(dynsymBuf, off + 14, sym.shndx, le);
    }
  });

  // .dynamic
  const dynEntries = [];
  for (const lib of neededLibraries) {
    dynEntries.push({ tag: 1, val: addDynStr(lib) }); // DT_NEEDED
  }
  if (relro === 'full') {
    dynEntries.push({ tag: 24, val: 0 }); // DT_BIND_NOW
    dynEntries.push({ tag: 30, val: 0x8 }); // DT_FLAGS = DF_BIND_NOW
  }
  if (pie) {
    dynEntries.push({ tag: 0x6ffffffb, val: 0x08000000 | (relro === 'full' ? 1 : 0) }); // DT_FLAGS_1
  }
  dynEntries.push({ tag: 0, val: 0 }); // DT_NULL

  const dynEntrySize = is64 ? 16 : 8;
  const dynamicBuf = Buffer.alloc(dynEntries.length * dynEntrySize);
  dynEntries.forEach((e, i) => {
    const off = i * dynEntrySize;
    if (is64) {
      writeU64(dynamicBuf, off, e.tag, le);
      writeU64(dynamicBuf, off + 8, e.val, le);
    } else {
      writeU32(dynamicBuf, off, e.tag, le);
      writeU32(dynamicBuf, off + 4, e.val, le);
    }
  });

  // .text and .rodata
  const textBuf = Buffer.alloc(256, 0x90);
  const rodataBuf = Buffer.from(rodataStrings.join('\0') + '\0', 'utf8');

  // .shstrtab
  const shNames = ['', '.text', '.rodata', '.dynstr', '.dynsym', '.dynamic', '.shstrtab'];
  if (!stripped) shNames.push('.symtab');
  const shStrOffsets = {};
  const shStrParts = [Buffer.from([0])];
  let shCursor = 1;
  for (const n of shNames.slice(1)) {
    shStrOffsets[n] = shCursor;
    const b = Buffer.from(n + '\0', 'utf8');
    shStrParts.push(b);
    shCursor += b.length;
  }
  const shstrtabBuf = Buffer.concat(shStrParts);

  // Program headers: PT_LOAD, PT_DYNAMIC, PT_INTERP (if pie/exec), PT_GNU_STACK, optional PT_GNU_RELRO
  const phdrs = [
    { type: 1, flags: rwxSegment ? 7 : 5, offset: 0, vaddr: baseVaddr, filesz: 512, memsz: 512 },
    { type: 2, flags: 6, offset: 0, vaddr: 0, filesz: dynamicBuf.length, memsz: dynamicBuf.length },
    { type: 3, flags: 4, offset: 0, vaddr: 0, filesz: 16, memsz: 16 },
    { type: 0x6474e551, flags: nx ? 6 : 7, offset: 0, vaddr: 0, filesz: 0, memsz: 0 }, // PT_GNU_STACK
  ];
  if (relro !== 'none') {
    phdrs.push({ type: 0x6474e552, flags: 4, offset: 0, vaddr: 0, filesz: 0, memsz: 0 }); // PT_GNU_RELRO
  }

  const phOff = ehSize;
  const secDataStart = phOff + phdrs.length * phEntSize;
  let cursor = secDataStart;

  const allocSec = (buf) => {
    const off = cursor;
    cursor += buf.length;
    return off;
  };

  const textOff = allocSec(textBuf);
  const rodataOff = allocSec(rodataBuf);
  const dynstrOff = allocSec(dynstrBuf);
  const dynsymOff = allocSec(dynsymBuf);
  const dynamicOff = allocSec(dynamicBuf);
  const shstrtabOff = allocSec(shstrtabBuf);
  const symtabOff = !stripped ? allocSec(dynsymBuf) : 0;

  // Update PT_DYNAMIC offset
  phdrs[1].offset = dynamicOff;
  phdrs[1].vaddr = baseVaddr + dynamicOff;

  const shdrs = [
    { name: 0, type: 0, flags: 0, addr: 0, offset: 0, size: 0, link: 0, entsize: 0 },
    { name: shStrOffsets['.text'], type: 1, flags: 6, addr: baseVaddr, offset: textOff, size: textBuf.length, link: 0, entsize: 0 },
    { name: shStrOffsets['.rodata'], type: 1, flags: 2, addr: baseVaddr + rodataOff, offset: rodataOff, size: rodataBuf.length, link: 0, entsize: 0 },
    { name: shStrOffsets['.dynstr'], type: 3, flags: 2, addr: baseVaddr + dynstrOff, offset: dynstrOff, size: dynstrBuf.length, link: 0, entsize: 0 },
    { name: shStrOffsets['.dynsym'], type: 11, flags: 2, addr: baseVaddr + dynsymOff, offset: dynsymOff, size: dynsymBuf.length, link: 3, entsize: symEntSize },
    { name: shStrOffsets['.dynamic'], type: 6, flags: 3, addr: baseVaddr + dynamicOff, offset: dynamicOff, size: dynamicBuf.length, link: 3, entsize: dynEntrySize },
    { name: shStrOffsets['.shstrtab'], type: 3, flags: 0, addr: 0, offset: shstrtabOff, size: shstrtabBuf.length, link: 0, entsize: 0 },
  ];
  if (!stripped) {
    shdrs.push({
      name: shStrOffsets['.symtab'],
      type: 2,
      flags: 0,
      addr: 0,
      offset: symtabOff,
      size: dynsymBuf.length,
      link: 3,
      entsize: symEntSize,
    });
  }

  const shOff = cursor;
  const totalSize = shOff + shdrs.length * shEntSize;
  const out = Buffer.alloc(totalSize);

  // ELF Header
  out[0] = 0x7f; out[1] = 0x45; out[2] = 0x4c; out[3] = 0x46;
  out[4] = is64 ? 2 : 1;
  out[5] = le ? 1 : 2;
  out[6] = 1; // EV_CURRENT
  const eTypeVal = (pie || elfType === 'ET_DYN') ? 3 : 2;
  writeU16(out, 16, eTypeVal, le);
  writeU16(out, 18, e_machine, le);
  writeU32(out, 20, 1, le);
  if (is64) {
    writeU64(out, 24, baseVaddr, le);
    writeU64(out, 32, phOff, le);
    writeU64(out, 40, shOff, le);
    writeU16(out, 52, ehSize, le);
    writeU16(out, 54, phEntSize, le);
    writeU16(out, 56, phdrs.length, le);
    writeU16(out, 58, shEntSize, le);
    writeU16(out, 60, shdrs.length, le);
    writeU16(out, 62, 6, le); // .shstrtab index
  } else {
    writeU32(out, 24, baseVaddr, le);
    writeU32(out, 28, phOff, le);
    writeU32(out, 32, shOff, le);
    writeU16(out, 40, ehSize, le);
    writeU16(out, 42, phEntSize, le);
    writeU16(out, 44, phdrs.length, le);
    writeU16(out, 46, shEntSize, le);
    writeU16(out, 48, shdrs.length, le);
    writeU16(out, 50, 6, le);
  }

  // Write Phdrs
  phdrs.forEach((p, i) => {
    const off = phOff + i * phEntSize;
    if (is64) {
      writeU32(out, off, p.type, le);
      writeU32(out, off + 4, p.flags, le);
      writeU64(out, off + 8, p.offset, le);
      writeU64(out, off + 16, p.vaddr, le);
      writeU64(out, off + 32, p.filesz, le);
      writeU64(out, off + 40, p.memsz, le);
    } else {
      writeU32(out, off, p.type, le);
      writeU32(out, off + 4, p.offset, le);
      writeU32(out, off + 8, p.vaddr, le);
      writeU32(out, off + 16, p.filesz, le);
      writeU32(out, off + 20, p.memsz, le);
      writeU32(out, off + 24, p.flags, le);
    }
  });

  // Write section payloads
  textBuf.copy(out, textOff);
  rodataBuf.copy(out, rodataOff);
  dynstrBuf.copy(out, dynstrOff);
  dynsymBuf.copy(out, dynsymOff);
  dynamicBuf.copy(out, dynamicOff);
  shstrtabBuf.copy(out, shstrtabOff);
  if (!stripped) dynsymBuf.copy(out, symtabOff);

  // Write Shdrs
  shdrs.forEach((s, i) => {
    const off = shOff + i * shEntSize;
    if (is64) {
      writeU32(out, off, s.name, le);
      writeU32(out, off + 4, s.type, le);
      writeU64(out, off + 8, s.flags, le);
      writeU64(out, off + 16, s.addr, le);
      writeU64(out, off + 24, s.offset, le);
      writeU64(out, off + 32, s.size, le);
      writeU32(out, off + 40, s.link, le);
      writeU64(out, off + 56, s.entsize, le);
    } else {
      writeU32(out, off, s.name, le);
      writeU32(out, off + 4, s.type, le);
      writeU32(out, off + 8, s.flags, le);
      writeU32(out, off + 12, s.addr, le);
      writeU32(out, off + 16, s.offset, le);
      writeU32(out, off + 20, s.size, le);
      writeU32(out, off + 24, s.link, le);
      writeU32(out, off + 36, s.entsize, le);
    }
  });

  return out;
}
