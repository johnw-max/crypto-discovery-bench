export function process({context}) { return {asof:context.query[0],scope:context.query.slice(1),rows:context.registrations}; }
