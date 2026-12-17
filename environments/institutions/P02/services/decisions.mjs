export function process({document}) { return {items:document.envelopes.map(e=>e.raw)}; }
