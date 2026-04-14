import { Button } from "@/components/ui/button";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { Link, useLocation } from "wouter";
import { useQueryClient } from "@tanstack/react-query";

interface SIEMNavigationProps {
  title: string;
  icon?: React.ComponentType<{ className?: string }>;
  children?: React.ReactNode;
  backTo?: string;
  showBack?: boolean;
  showRefresh?: boolean;
}

export default function SIEMNavigation({ 
  title, 
  icon: Icon, 
  children, 
  backTo = "/", 
  showBack = true, 
  showRefresh = true 
}: SIEMNavigationProps) {
  const [location] = useLocation();
  const queryClient = useQueryClient();

  const handleBack = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = backTo;
    }
  };

  const handleRefresh = () => {
    // Invalidate all queries to refresh data
    queryClient.invalidateQueries();
    // Also refresh the page if needed
    window.location.reload();
  };

  return (
    <header className="border-b bg-white dark:bg-gray-800 shadow-sm">
      <div className="container mx-auto px-4 py-4">
        <div className="flex justify-between items-center">
          <div className="flex items-center space-x-4">
            {showBack && (
              <div className="flex items-center space-x-2">
                <Button 
                  variant="ghost" 
                  size="sm" 
                  onClick={handleBack}
                  data-testid="button-back"
                  className="flex items-center space-x-2"
                >
                  <ArrowLeft className="h-4 w-4" />
                  <span>Back</span>
                </Button>
                
                {showRefresh && (
                  <Button 
                    variant="ghost" 
                    size="sm" 
                    onClick={handleRefresh}
                    data-testid="button-refresh"
                    className="flex items-center space-x-2"
                  >
                    <RefreshCw className="h-4 w-4" />
                    <span>Refresh</span>
                  </Button>
                )}
              </div>
            )}
            
            <div className="flex items-center space-x-2">
              {Icon && <Icon className="h-8 w-8 text-blue-600" />}
              <h1 className="text-2xl font-bold text-gray-900 dark:text-white">
                {title}
              </h1>
            </div>
          </div>
          
          {children && (
            <div className="flex items-center space-x-2">
              {children}
            </div>
          )}
        </div>
      </div>
    </header>
  );
}