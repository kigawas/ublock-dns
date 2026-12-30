// The Cloudflare Vite plugin imports .bin files as raw bytes.
declare module '*.bin' {
  const data: ArrayBuffer;
  export default data;
}
