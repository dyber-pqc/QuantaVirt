

export const index = 5;
let component_cache;
export const component = async () => component_cache ??= (await import('../entries/pages/network/_page.svelte.js')).default;
export const imports = ["_app/immutable/nodes/5.D-NByCr-.js","_app/immutable/chunks/ald3s0Sl.js","_app/immutable/chunks/DLT842Fk.js","_app/immutable/chunks/BGZvzdp9.js","_app/immutable/chunks/C1FmrZbK.js","_app/immutable/chunks/BMFvkrwM.js","_app/immutable/chunks/HU3egJc6.js","_app/immutable/chunks/D6YF6ztN.js"];
export const stylesheets = [];
export const fonts = [];
