export function process(input, parents) {
  return {lot:parents["lot-reserve"].lot,reconnected:parents["lot-reserve"].arrival,article:parents["article-review"].article,missing:parents["article-review"].missing,state:parents["hold-reason"].state};
}
