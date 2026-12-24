/**
 * Zip and tar.gz files that come out byte for byte the same every time, so a
 * published checksum can be checked against a build from source.
 */
import { crc32, deflateRawSync, gzipSync } from "node:zlib";

export interface ArchiveFile {
  /** Forward slashes, no leading slash. */
  path: string;
  data: Buffer;
  executable?: boolean;
}

/** 1 January 2020: old enough for every tool, the same on every machine. */
const DOS_DATE = ((2020 - 1980) << 9) | (1 << 5) | 1;
const UNIX_TIME = Date.UTC(2020, 0, 1) / 1000;

const byPath = (files: readonly ArchiveFile[]) =>
  [...files].sort((a, b) => (a.path < b.path ? -1 : 1));

export function zip(files: readonly ArchiveFile[]): Buffer {
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const f of byPath(files)) {
    const name = Buffer.from(f.path, "utf8");
    const packed = deflateRawSync(f.data, { level: 9 });
    // Shared by the entry itself and the directory at the end.
    const about = Buffer.alloc(26);
    about.writeUInt16LE(20, 0); // needs version 2.0
    about.writeUInt16LE(0x0800, 2); // names are UTF-8
    about.writeUInt16LE(8, 4); // deflate
    about.writeUInt16LE(0, 6);
    about.writeUInt16LE(DOS_DATE, 8);
    about.writeUInt32LE(crc32(f.data), 10);
    about.writeUInt32LE(packed.length, 14);
    about.writeUInt32LE(f.data.length, 18);
    about.writeUInt16LE(name.length, 22);

    parts.push(Buffer.from("PK\x03\x04", "latin1"), about, name, packed);
    const entry = Buffer.alloc(14);
    entry.writeUInt32LE(((f.executable ? 0o100755 : 0o100644) << 16) >>> 0, 6);
    entry.writeUInt32LE(offset, 10);
    directory.push(
      Buffer.from("PK\x01\x02\x14\x03", "latin1"), // made on Unix, version 2.0
      about,
      entry,
      name,
    );
    offset += 30 + name.length + packed.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", 0, "latin1");
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, central, end]);
}

export function tarGz(files: readonly ArchiveFile[]): Buffer {
  const parts: Buffer[] = [];
  for (const f of byPath(files)) {
    if (Buffer.byteLength(f.path) > 100) throw new Error(`Path too long for tar: ${f.path}`);
    const head = Buffer.alloc(512);
    const octal = (n: number, at: number, length: number) =>
      head.write(`${n.toString(8).padStart(length - 1, "0")}\0`, at, "latin1");
    head.write(f.path, 0, "utf8");
    octal(f.executable ? 0o755 : 0o644, 100, 8);
    octal(0, 108, 8);
    octal(0, 116, 8);
    octal(f.data.length, 124, 12);
    octal(UNIX_TIME, 136, 12);
    head.write("        ", 148, "latin1");
    head.write("0", 156, "latin1");
    head.write("ustar\x0000", 257, "latin1");
    const sum = head.reduce((n, b) => n + b, 0);
    head.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "latin1");
    parts.push(head, f.data, Buffer.alloc((512 - (f.data.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  const gz = gzipSync(Buffer.concat(parts), { level: 9 });
  gz[9] = 255; // The operating system byte differs between machines.
  return gz;
}
