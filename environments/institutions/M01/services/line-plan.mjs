export function process(input, parents) {
  const {line,permittedPackage,required,lot}=input.context.station;return {line,permittedPackage,required,lot:lot??null};
}
