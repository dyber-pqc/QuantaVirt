
// this file is generated — do not edit it


declare module "svelte/elements" {
	export interface HTMLAttributes<T> {
		'data-sveltekit-keepfocus'?: true | '' | 'off' | undefined | null;
		'data-sveltekit-noscroll'?: true | '' | 'off' | undefined | null;
		'data-sveltekit-preload-code'?:
			| true
			| ''
			| 'eager'
			| 'viewport'
			| 'hover'
			| 'tap'
			| 'off'
			| undefined
			| null;
		'data-sveltekit-preload-data'?: true | '' | 'hover' | 'tap' | 'off' | undefined | null;
		'data-sveltekit-reload'?: true | '' | 'off' | undefined | null;
		'data-sveltekit-replacestate'?: true | '' | 'off' | undefined | null;
	}
}

export {};


declare module "$app/types" {
	export interface AppTypes {
		RouteId(): "/" | "/hosts" | "/migrations" | "/network" | "/security" | "/settings" | "/storage" | "/vms";
		RouteParams(): {
			
		};
		LayoutParams(): {
			"/": Record<string, never>;
			"/hosts": Record<string, never>;
			"/migrations": Record<string, never>;
			"/network": Record<string, never>;
			"/security": Record<string, never>;
			"/settings": Record<string, never>;
			"/storage": Record<string, never>;
			"/vms": Record<string, never>
		};
		Pathname(): "/" | "/hosts" | "/migrations" | "/network" | "/security" | "/settings" | "/storage" | "/vms";
		ResolvedPathname(): `${"" | `/${string}`}${ReturnType<AppTypes['Pathname']>}`;
		Asset(): "/favicon.png" | "/novnc/vnc.html" | string & {};
	}
}