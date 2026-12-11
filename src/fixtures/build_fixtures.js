import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { CONFIG } from '../config.js';
import { buildSyntheticElf } from './elf_builder.js';

/**
 * Generates realistic open-source-style IoT firmware .bin test fixtures
 * across MIPS, ARM32, ARM64, and x86_64 packed in uImage, TRX, SquashFS, and cpio/tar containers.
 * All credentials in these test fixtures are synthetic lab test strings (never real secrets).
 */

export function packCpioNewc(entries) {
  const chunks = [];
  let ino = 1;

  const appendEntry = (name, mode, dataBuf) => {
    const nameBuf = Buffer.from(name + '\0', 'utf8');
    const hdr = [
      '070701',
      (ino++).toString(16).padStart(8, '0'),
      mode.toString(16).padStart(8, '0'),
      '00000000',
      '00000000',
      '00000001',
      '00000000',
      dataBuf.length.toString(16).padStart(8, '0'),
      '00000000',
      '00000000',
      '00000000',
      '00000000',
      nameBuf.length.toString(16).padStart(8, '0'),
      '00000000',
    ].join('');
    chunks.push(Buffer.from(hdr, 'ascii'));
    chunks.push(nameBuf);
    const hdrPad = (4 - ((110 + nameBuf.length) % 4)) % 4;
    if (hdrPad > 0) chunks.push(Buffer.alloc(hdrPad));
    if (dataBuf.length > 0) {
      chunks.push(dataBuf);
      const dataPad = (4 - (dataBuf.length % 4)) % 4;
      if (dataPad > 0) chunks.push(Buffer.alloc(dataPad));
    }
  };

  for (const e of entries) {
    const mode = e.type === 'dir' ? 0o040755 : 0o100755;
    appendEntry(e.path.replace(/^\/+/, ''), mode, e.data || Buffer.alloc(0));
  }
  appendEntry('TRAILER!!!', 0, Buffer.alloc(0));
  return Buffer.concat(chunks);
}

export function packPosixTar(entries) {
  const blocks = [];
  for (const e of entries) {
    const data = e.data || Buffer.alloc(0);
    const header = Buffer.alloc(512);
    const name = e.path.replace(/^\/+/, '');
    header.write(name.slice(0, 99), 0, 'utf8');
    header.write((e.type === 'dir' ? '0000755' : '0000755') + '\0', 100, 'ascii');
    header.write('0000000\0', 108, 'ascii');
    header.write('0000000\0', 116, 'ascii');
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
    header.write('14500000000\0', 136, 'ascii');
    header.fill(0x20, 148, 156);
    header[156] = e.type === 'dir' ? 53 : 48; // '5' or '0'
    header.write('ustar\0', 257, 'ascii');
    header.write('00', 263, 'ascii');

    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i];
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');

    blocks.push(header);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem));
    }
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

function makeUImageHeader(payloadLen, name = 'OpenWrt-MIPS-Firmware') {
  const hdr = Buffer.alloc(64);
  hdr.writeUInt32BE(0x27051956, 0); // IH_MAGIC
  hdr.writeUInt32BE(payloadLen, 12);
  hdr.write(name.slice(0, 31), 32, 'ascii');
  return hdr;
}

function makeTrxHeader(payloadLen) {
  const hdr = Buffer.alloc(28);
  hdr.write('HDR0', 0, 'ascii');
  hdr.writeUInt32LE(payloadLen + 28, 4);
  return hdr;
}

function makeSquashFsSuperblock(endian = 'little', inodeCount = 12, bytesUsed = 4096) {
  const sb = Buffer.alloc(96);
  sb.write(endian === 'little' ? 'hsqs' : 'sqsh', 0, 'ascii');
  const w32 = (off, v) => (endian === 'little' ? sb.writeUInt32LE(v, off) : sb.writeUInt32BE(v, off));
  const w16 = (off, v) => (endian === 'little' ? sb.writeUInt16LE(v, off) : sb.writeUInt16BE(v, off));
  w32(4, inodeCount);
  w32(12, 131072);
  w16(20, 1); // gzip
  w16(28, 4); // v4.0
  w16(30, 0);
  if (endian === 'little') sb.writeBigUInt64LE(BigInt(bytesUsed), 40);
  else sb.writeBigUInt64BE(BigInt(bytesUsed), 40);
  return sb;
}

export function buildAllFixtures(outDir = CONFIG.fixturesDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const built = [];

  // 1. OpenWrt-style MIPS32 Big-Endian Router Firmware (uImage + SquashFS + gzip + cpio)
  {
    const httpdElf = buildSyntheticElf({
      architecture: 'MIPS',
      nx: true,
      pie: false,
      relro: 'partial',
      stackCanary: false,
      fortify: false,
      stripped: true,
      imports: ['strcpy', 'system', 'getenv', 'MD5_Init'],
      definedFunctions: ['cgi_diag_handler', 'apply_lan_config'],
      rodataStrings: ['http_param:host', '/cgi-bin/diag', 'lan_ipaddr'],
    });
    const upnpElf = buildSyntheticElf({
      architecture: 'MIPS',
      nx: false,
      pie: false,
      relro: 'none',
      stackCanary: false,
      fortify: false,
      stripped: true,
      imports: ['sprintf', 'memcpy', 'recv'],
      definedFunctions: ['upnp_add_port_mapping'],
      rodataStrings: ['NewInternalClient', 'SOAPAction'],
    });
    const busyboxElf = buildSyntheticElf({
      architecture: 'MIPS',
      nx: true,
      pie: true,
      relro: 'full',
      stackCanary: true,
      fortify: true,
      stripped: false,
      imports: ['printf'],
      definedFunctions: ['busybox_main'],
    });

    const cpio = packCpioNewc([
      { path: 'bin', type: 'dir' },
      { path: 'bin/httpd', type: 'file', data: httpdElf },
      { path: 'bin/busybox', type: 'file', data: busyboxElf },
      { path: 'usr', type: 'dir' },
      { path: 'usr/sbin', type: 'dir' },
      { path: 'usr/sbin/miniupnpd', type: 'file', data: upnpElf },
      { path: 'etc', type: 'dir' },
      { path: 'etc/config.ini', type: 'file', data: Buffer.from('admin_pass=LabRouterTestPass2026!\napi_key=FWX_TEST_TOKEN_9988776655\ncipher=RC4\n', 'utf8') },
      { path: 'etc/shadow', type: 'file', data: Buffer.from('root:$1$salttest$abcdefgh1234567890:19000:0:99999:7:::\n', 'utf8') },
      { path: 'etc/ota.conf', type: 'file', data: Buffer.from('ota_url=http://updates.example.invalid/fw.bin\nverify_sig=false\n', 'utf8') },
      { path: 'etc/device.key', type: 'file', data: Buffer.from('-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestSyntheticKeyMaterialOnlyForLabTesting1234567890\n-----END RSA PRIVATE KEY-----\n', 'utf8') },
    ]);
    const gz = zlib.gzipSync(cpio);
    const squash = Buffer.concat([makeSquashFsSuperblock('big', 11, gz.length), gz]);
    const uImage = Buffer.concat([makeUImageHeader(squash.length, 'OpenWrt-ar71xx-MIPS'), squash]);

    const filePath = path.join(outDir, 'openwrt-ar71xx-mips-router.bin');
    fs.writeFileSync(filePath, uImage);
    built.push(filePath);
  }

  // 2. IP Camera ARM32 Firmware (TRX + gzip + tar)
  {
    const camServerElf = buildSyntheticElf({
      architecture: 'ARM32',
      nx: false,
      pie: false,
      relro: 'none',
      stackCanary: false,
      fortify: false,
      stripped: true,
      rwxSegment: true,
      imports: ['strcpy', 'popen', 'printf', 'DES_ecb_encrypt'],
      definedFunctions: ['rtsp_cgi_handler', 'mqtt_on_message'],
      rodataStrings: ['mqtt_payload:message', 'http_param:cmd'],
    });
    const tar = packPosixTar([
      { path: 'bin', type: 'dir' },
      { path: 'bin/ipcam_httpd', type: 'file', data: camServerElf },
      { path: 'usr', type: 'dir' },
      { path: 'usr/bin', type: 'dir' },
      { path: 'usr/bin/mqtt_agent', type: 'file', data: camServerElf },
      { path: 'etc', type: 'dir' },
      { path: 'etc/mqtt.conf', type: 'file', data: Buffer.from('mqtt_secret=CamLabSecretToken_2026_XYZ\nalgo=md5\n', 'utf8') },
    ]);
    const gz = zlib.gzipSync(tar);
    const trx = Buffer.concat([makeTrxHeader(gz.length), gz]);

    const filePath = path.join(outDir, 'ipcam-hi3518-arm32.bin');
    fs.writeFileSync(filePath, trx);
    built.push(filePath);
  }

  // 3. Edge Gateway ARM64 Firmware (SquashFS + gzip + cpio)
  {
    const gwElf = buildSyntheticElf({
      architecture: 'ARM64',
      nx: true,
      pie: true,
      relro: 'full',
      stackCanary: true,
      fortify: true,
      stripped: false,
      imports: ['memcpy', 'SHA1_Init'],
      definedFunctions: ['gateway_telemetry_sync'],
      rodataStrings: ['http_param:node_id'],
    });
    const cpio = packCpioNewc([
      { path: 'usr', type: 'dir' },
      { path: 'usr/bin', type: 'dir' },
      { path: 'usr/bin/edge_gateway', type: 'file', data: gwElf },
      { path: 'etc', type: 'dir' },
      { path: 'etc/ota.conf', type: 'file', data: Buffer.from('ota_url=https://updates.example.invalid/gw.bin\nverify_sig=true\nsig_alg=ed25519\n', 'utf8') },
    ]);
    const gz = zlib.gzipSync(cpio);
    const squash = Buffer.concat([makeSquashFsSuperblock('little', 4, gz.length), gz]);

    const filePath = path.join(outDir, 'edge-gateway-arm64.bin');
    fs.writeFileSync(filePath, squash);
    built.push(filePath);
  }

  // 4. NAS x86_64 + MIPSEL hybrid appliance (gzip + cpio)
  {
    const nasElf = buildSyntheticElf({
      architecture: 'x86_64',
      nx: true,
      pie: true,
      relro: 'partial',
      stackCanary: false,
      fortify: false,
      stripped: true,
      imports: ['sprintf', 'system', 'recv'],
      definedFunctions: ['smb_web_ui_handler'],
      rodataStrings: ['http_param:share_name'],
    });
    const cpio = packCpioNewc([
      { path: 'sbin', type: 'dir' },
      { path: 'sbin/nas_httpd', type: 'file', data: nasElf },
      { path: 'etc', type: 'dir' },
      { path: 'etc/smb_auth.cfg', type: 'file', data: Buffer.from('auth_token=NASSyntheticToken9876543210ABC\n', 'utf8') },
    ]);
    const gz = zlib.gzipSync(cpio);
    const filePath = path.join(outDir, 'nas-appliance-x86_64.bin');
    fs.writeFileSync(filePath, gz);
    built.push(filePath);
  }

  return built;
}

if (process.argv[1] && process.argv[1].endsWith('build_fixtures.js')) {
  const files = buildAllFixtures();
  console.log('Generated firmware fixtures:', files);
}
