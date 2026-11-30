export async function verifyEndpointStream(session) {
  const { kind, stream } = await session.acceptStream();
  if (kind !== "endpoint.echo") throw new Error("unexpected stream kind");
  const expected = [0, 255, 42];
  let offset = 0;
  for (let chunk; (chunk = await stream.read()) !== null;) {
    for (const byte of chunk) {
      if (byte !== expected[offset++]) throw new Error("unexpected stream payload");
    }
  }
  if (offset !== expected.length) throw new Error("incomplete stream payload");
  if (await stream.write(Uint8Array.from([42, 255, 0])) !== 3) throw new Error("short stream write");
  await stream.closeWrite();
}
