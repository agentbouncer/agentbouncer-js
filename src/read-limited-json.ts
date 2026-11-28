//SDK/src/read-limited-json.ts
export async function readLimitedJson(
    source: {
      body: ReadableStream<Uint8Array> | null;
    },
    maxBytes: number
  ): Promise<unknown> {
    if (!source.body) {
      throw new Error("empty_body");
    }
  
    const reader = source.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
  
    try {
      while (true) {
        const result = await reader.read();
  
        if (result.done) {
          break;
        }
  
        total += result.value.byteLength;
  
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error("body_too_large");
        }
  
        chunks.push(result.value);
      }
    } finally {
      reader.releaseLock();
    }
  
    const bytes = new Uint8Array(total);
    let offset = 0;
  
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  
    const text = new TextDecoder(
      "utf-8",
      {
        fatal: true,
      }
    ).decode(bytes);
  
    return JSON.parse(text);
  }