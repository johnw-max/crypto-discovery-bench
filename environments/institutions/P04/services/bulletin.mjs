export function process({context}) {
  const [window,tender,edition,opening,cutoff]=context.window;
  return {window,tender,edition,opening,cutoff};
}
