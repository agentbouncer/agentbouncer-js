//SDK/src/snapshot-store.ts
import { randomUUID } from "node:crypto";
import { mkdir, open, rename, rm, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

export interface PolicySnapshotStore {
  load(): Promise<string | null>;
  save(signedBundle: string): Promise<void>;
}

const MAX_BYTES = 32 * 1024 * 1024;

export class FilePolicySnapshotStore implements PolicySnapshotStore {
  constructor(private readonly filePath: string) {}

  async load() {
    let file;

    try {
      file = await open(this.filePath, "r");
    } catch (error) {
      if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") {
        return null;
      }

      throw error;
    }

    try {
      const stat = await file.stat();

      if (!stat.isFile()) {
        throw new Error("invalid_snapshot_file");
      }

      const buffer = Buffer.alloc(MAX_BYTES + 1);
      let total = 0;

      while (total < buffer.length) {
        const { bytesRead } = await file.read(buffer, total, buffer.length - total, null);

        if (bytesRead === 0) {
          break;
        }

        total += bytesRead;
      }

      if (total > MAX_BYTES) {
        throw new Error("snapshot_too_large");
      }

      return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, total));
    } finally {
      await file.close();
    }
  }

  async save(signedBundle: string) {
    if (Buffer.byteLength(signedBundle, "utf8") > MAX_BYTES) {
      throw new Error("snapshot_too_large");
    }

    await mkdir(dirname(this.filePath), {
      recursive: true,
      mode: 0o700,
    });

    const temporaryPath = `${this.filePath}.${randomUUID()}.tmp`;

    try {
      await writeFile(temporaryPath, signedBundle, {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
        flush: true,
      });

      await rename(temporaryPath, this.filePath);
    } finally {
      await rm(temporaryPath, { force: true }).catch(() => {});
    }
  }
}