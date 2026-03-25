

export const index = 5;
let component_cache;
export const component = async () => component_cache ??= (await import('../entries/pages/network/_page.svelte.js')).default;
export const imports = ["_app/immutable/nodes/5.Cz-EWRkO.js","_app/immutable/chunks/CBCgNrSv.js","_app/immutable/chunks/ilpWlf4g.js","_app/immutable/chunks/B9zv4Cmx.js","_app/immutable/chunks/C1FmrZbK.js","_app/immutable/chunks/CC88wkRF.js","_app/immutable/chunks/pWaKbj5E.js","_app/immutable/chunks/8cxtxeH7.js"];
export const stylesheets = [];
export const fonts = [];
