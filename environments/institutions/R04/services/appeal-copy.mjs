export function process(_, { custody, "desk-policy": policy }) {
  return { preservedPhoto: custody.photo, independentPaperReview: policy.fallbackHours <= policy.toleratedHours,
    sourceSignatureVerifyUntil: custody.reviewUntil, privatePhotoYears: custody.retentionYears };
}
