declare module "node:zlib" {
  export const createZstdDecompress: (() => NodeJS.ReadWriteStream) | undefined;
  export const zstdCompressSync:
    | ((buf: Buffer, options?: { params?: Record<number, number> }) => Buffer)
    | undefined;
}
