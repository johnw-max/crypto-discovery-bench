export function process({document,context}) {
  const [area,number,revision,action]=document.payload;
  return {area,number,revision,action,seq:document.registerSequence,ref:document.contentRef,verified:context.verified};
}
