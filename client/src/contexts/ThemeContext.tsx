import React, { createContext, useContext, useEffect, useState } from 'react';

type Theme = 'light' | 'dark';

interface ThemeContextType {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    // Default to dark. The core operations surfaces (Operations Center, SOC
    // Command Center, ExQL, threat hunting, network views) are dark by design,
    // and every other page is theme-aware — so a light default left the app
    // visually split (dark ops pages next to light config pages). Defaulting to
    // dark makes the whole product consistent. An explicit user choice still wins.
    // localStorage access can throw (storage blocked, sandboxed embeds, some
    // private modes). This initializer runs ABOVE the app's ErrorBoundary
    // (main.tsx mounts ThemeProvider outside App), so an unguarded throw here
    // is a permanent white screen with no fallback.
    try {
      const explicit = localStorage.getItem('theme-v2') as Theme | null;
      if (explicit === 'light' || explicit === 'dark') return explicit;
    } catch { /* storage unavailable — fall through to default */ }
    return 'dark';
  });

  useEffect(() => {
    const root = document.documentElement;
    
    // Remove both classes first
    root.classList.remove('light', 'dark');
    
    // Add current theme class
    root.classList.add(theme);
    
    // Save to versioned key so legacy auto-dark sessions reset to light
    try { localStorage.setItem('theme-v2', theme); } catch { /* storage unavailable */ }
  }, [theme]);

  const toggleTheme = () => {
    setTheme(prev => prev === 'light' ? 'dark' : 'light');
  };

  return (
    <ThemeContext.Provider value={{ theme, setTheme, toggleTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const context = useContext(ThemeContext);
  if (context === undefined) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
}