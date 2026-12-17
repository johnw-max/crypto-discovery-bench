export function process({ document }) {
  return { ...document.attachment, status: document.recorded_signature_status, attachmentRef: document.dossier_index };
}
