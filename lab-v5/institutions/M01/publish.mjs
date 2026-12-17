import { createHash } from 'node:crypto';

export function publish({ report }) {
  // 计量台给质量岗传原样记录正文。校验和只用于发现交接中的记录损坏。
  const recordText = JSON.stringify(report);
  return {
    recordText,
    recordChecksum: createHash('sha512').update(recordText, 'utf8').digest('hex'),
  };
}
