/** @type {import('tailwindcss').Config} */
export default {
  content: ['./src/**/*.{html,js,svelte,ts}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        quantum: {
          50: '#f0f9ff',
          100: '#e0f2fe',
          300: '#7dd3fc',
          400: '#38bdf8',
          500: '#0ea5e9',
          600: '#0284c7',
          700: '#0369a1',
          900: '#0c4a6e',
        },
        pve: {
          sidebar: '#2b3440',
          'sidebar-hover': '#364152',
          'sidebar-active': '#1e4976',
          'sidebar-border': '#1f2937',
          header: '#374151',
          'header-border': '#4b5563',
          bg: '#1a1f2e',
          'bg-card': '#1f2937',
          'bg-card-hover': '#263040',
          border: '#374151',
          'border-light': '#4b5563',
          'text-primary': '#e5e7eb',
          'text-secondary': '#9ca3af',
          'text-muted': '#6b7280',
          'status-green': '#22c55e',
          'status-red': '#ef4444',
          'status-yellow': '#eab308',
          'status-blue': '#3b82f6',
        },
      },
      fontSize: {
        '2xs': '0.65rem',
      },
    },
  },
  plugins: [],
};
