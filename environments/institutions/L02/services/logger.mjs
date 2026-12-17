export function process({document}) {
  return {lot:[document.site,document.box,document.seal],rows:document.measurements};
}
