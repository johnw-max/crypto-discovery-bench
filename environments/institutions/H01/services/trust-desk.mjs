export function process(_, {reader,frame}) {
  return {reader:reader.reader, issuerKnown:reader.trustsIssuer === true, frameUsable:frame.accepted};
}
