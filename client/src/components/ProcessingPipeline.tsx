import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Check, Clock, Loader, User } from "lucide-react";
import type { UploadedFile } from "@shared/schema";

export default function ProcessingPipeline() {
  const { data: files = [] } = useQuery<UploadedFile[]>({
    queryKey: ["/api/files"],
  });

  const steps = [
    {
      name: "Data Ingestion",
      description: `${files.length} files processed`,
      status: "completed",
      time: "2 min ago",
    },
    {
      name: "BizPlane Agent Analysis", 
      description: "AI preprocessing complete",
      status: "completed",
      time: "5 min ago",
    },
    {
      name: "Multi-LLM Processing",
      description: "Running on 3 models",
      status: "processing",
      time: "In progress",
    },
    {
      name: "Report Generation",
      description: "Pending analysis completion",
      status: "pending",
      time: "Queued",
    },
    {
      name: "Human Validation",
      description: "Awaiting review",
      status: "pending", 
      time: "Pending",
    },
  ];

  const getStepIcon = (status: string) => {
    switch (status) {
      case "completed":
        return <Check className="text-white text-sm w-4 h-4" />;
      case "processing":
        return <Loader className="text-white text-sm w-4 h-4 animate-spin" />;
      default:
        return <Clock className="text-gray-600 text-sm w-4 h-4" />;
    }
  };

  const getStepColor = (status: string) => {
    switch (status) {
      case "completed":
        return "bg-green-500";
      case "processing":
        return "bg-yellow-500";
      default:
        return "bg-gray-300";
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Processing Pipeline</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {steps.map((step, index) => (
            <div key={index} className="flex items-center space-x-3">
              <div className={`w-8 h-8 rounded-full flex items-center justify-center ${getStepColor(step.status)}`}>
                {getStepIcon(step.status)}
              </div>
              <div className="flex-1">
                <p className={`text-sm font-medium ${step.status === 'pending' ? 'text-gray-500' : 'text-gray-900 dark:text-gray-100'}`}>
                  {step.name}
                </p>
                <p className={`text-xs ${step.status === 'pending' ? 'text-gray-500 dark:text-gray-400' : 'text-gray-600 dark:text-gray-400'}`}>
                  {step.description}
                </p>
              </div>
              <span className={`text-xs ${step.status === 'pending' ? 'text-gray-500 dark:text-gray-400' : 'text-gray-600 dark:text-gray-400'}`}>
                {step.time}
              </span>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
