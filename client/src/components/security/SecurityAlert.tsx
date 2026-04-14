import { AlertTriangle, Shield, Lock } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";

interface SecurityAlertProps {
  type: "warning" | "error" | "info";
  title: string;
  description: string;
  severity?: "low" | "medium" | "high" | "critical";
}

export function SecurityAlert({ type, title, description, severity }: SecurityAlertProps) {
  const getIcon = () => {
    switch (type) {
      case "error":
        return <AlertTriangle className="h-4 w-4" />;
      case "warning":
        return <Shield className="h-4 w-4" />;
      case "info":
        return <Lock className="h-4 w-4" />;
      default:
        return <AlertTriangle className="h-4 w-4" />;
    }
  };

  const getVariant = () => {
    switch (type) {
      case "error":
        return "destructive" as const;
      case "warning":
        return "default" as const;
      case "info":
        return "default" as const;
      default:
        return "default" as const;
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "destructive";
      case "high":
        return "destructive";
      case "medium":
        return "secondary";
      case "low":
        return "outline";
      default:
        return "outline";
    }
  };

  return (
    <Alert variant={getVariant()} className="mb-4">
      {getIcon()}
      <AlertTitle className="flex items-center justify-between">
        <span>{title}</span>
        {severity && (
          <Badge variant={getSeverityColor(severity) as any} className="ml-2">
            {severity.toUpperCase()}
          </Badge>
        )}
      </AlertTitle>
      <AlertDescription>{description}</AlertDescription>
    </Alert>
  );
}