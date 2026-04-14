import { Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useTheme } from "@/contexts/ThemeContext";

interface EnhancedThemeToggleProps {
  variant?: "default" | "prominent" | "floating";
  showLabel?: boolean;
}

export function EnhancedThemeToggle({ variant = "default", showLabel = false }: EnhancedThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();

  if (variant === "prominent") {
    return (
      <Button
        onClick={toggleTheme}
        className={`
          ${showLabel ? "px-4 py-2 h-auto" : "h-12 w-12"} 
          bg-gradient-to-r from-blue-500 to-purple-600 hover:from-blue-600 hover:to-purple-700 
          dark:from-yellow-500 dark:to-orange-600 dark:hover:from-yellow-600 dark:hover:to-orange-700
          text-white shadow-lg hover:shadow-xl transition-all duration-300 transform hover:scale-105
          border-0 rounded-xl
        `}
        size={showLabel ? "default" : "icon"}
      >
        {theme === 'light' ? (
          <Moon className={`${showLabel ? "h-4 w-4 mr-2" : "h-6 w-6"} text-white`} />
        ) : (
          <Sun className={`${showLabel ? "h-4 w-4 mr-2" : "h-6 w-6"} text-white`} />
        )}
        {showLabel && (
          <span className="font-medium">
            {theme === 'light' ? 'Dark Mode' : 'Light Mode'}
          </span>
        )}
        <span className="sr-only">Toggle theme</span>
      </Button>
    );
  }

  if (variant === "floating") {
    return (
      <div className="fixed bottom-6 right-6 z-50">
        <Button
          onClick={toggleTheme}
          className="h-14 w-14 rounded-full bg-white dark:bg-gray-800 shadow-2xl hover:shadow-3xl border-2 border-gray-200 dark:border-gray-600 hover:border-blue-400 dark:hover:border-yellow-400 transition-all duration-300 transform hover:scale-110"
          size="icon"
        >
          {theme === 'light' ? (
            <Moon className="h-6 w-6 text-gray-700 hover:text-blue-600 transition-colors" />
          ) : (
            <Sun className="h-6 w-6 text-yellow-500 hover:text-yellow-400 transition-colors" />
          )}
          <span className="sr-only">Toggle theme</span>
        </Button>
      </div>
    );
  }

  // Default variant
  return (
    <Button
      variant="outline"
      size="icon"
      onClick={toggleTheme}
      className="h-10 w-10 border-2 bg-white dark:bg-gray-800 border-gray-300 dark:border-gray-600 hover:bg-gray-50 dark:hover:bg-gray-700 transition-all duration-200 shadow-sm"
    >
      {theme === 'light' ? (
        <Moon className="h-5 w-5 text-gray-700 dark:text-gray-200" />
      ) : (
        <Sun className="h-5 w-5 text-yellow-500 dark:text-yellow-400" />
      )}
      <span className="sr-only">Toggle theme</span>
    </Button>
  );
}