import { createHash } from 'node:crypto';

export function publish(input) {
  const attachment = { report: input.report, case: input.case, object: input.object };
  const dossier_index = createHash('sha256').update(JSON.stringify(attachment)).digest('hex');
  return { attachment, dossier_index, recorded_signature_status: input.signature_status };
}
