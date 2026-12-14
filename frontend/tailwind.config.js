/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#090d16',
        'surface-header': '#0d121f',
        'surface-card': '#111726',
        'surface-subtle': '#1e293b',
        'border-default': 'rgba(255, 255, 255, 0.08)',
        aegis: {
          dark: '#090d16',
          card: '#111726',
          border: '#1e293b',
          accent: '#38bdf8',
          crimson: '#ef4444',
          amber: '#f59e0b',
          emerald: '#10b981',
        },
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
      },
    },
  },
  plugins: [],
};
