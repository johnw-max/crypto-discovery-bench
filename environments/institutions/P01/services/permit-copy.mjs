export function process({context}) {
  return {district:context.permit[0],number:context.permit[1],version:context.permit[2],verified:context.permitVerified};
}
