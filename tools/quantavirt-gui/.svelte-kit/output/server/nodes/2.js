

export const index = 2;
let component_cache;
export const component = async () => component_cache ??= (await import('../entries/pages/_page.svelte.js')).default;
export const imports = ["_app/immutable/nodes/2.CHLcWGU3.js","_app/immutable/chunks/k3BpExFW.js","_app/immutable/chunks/Nwpm_hyM.js"];
export const stylesheets = [];
export const fonts = [];
