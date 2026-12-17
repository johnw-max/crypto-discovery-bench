export function process(_, {reader,signin}) {
  return {duplicate:signin.scans.includes(JSON.stringify([...reader.scope,reader.ticket]))};
}
