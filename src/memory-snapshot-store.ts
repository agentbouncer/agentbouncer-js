// SDK/src/memory-snapshot-store.ts
import type { PolicySnapshotStore } from "./snapshot-store.js";

export class MemoryPolicySnapshotStore implements PolicySnapshotStore {
  private signedBundle: string | null = null;

  async load(): Promise<string | null> {
    return this.signedBundle;
  }

  async save(signedBundle: string): Promise<void> {
    this.signedBundle = signedBundle;
  }
}