import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import type { AiModelStatus } from "@shared/schema";

interface AIModelCardProps {
  model: AiModelStatus;
}

export default function AIModelCard({ model }: AIModelCardProps) {
  const getStatusColor = (status: string) => {
    switch (status) {
      case "active":
        return "bg-green-100 dark:bg-green-900/20 text-green-800 dark:text-green-400";
      case "processing":
        return "bg-yellow-100 dark:bg-yellow-900/20 text-yellow-800 dark:text-yellow-400";
      case "maintenance":
        return "bg-red-100 dark:bg-red-900/20 text-red-800 dark:text-red-400";
      default:
        return "bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-300";
    }
  };

  const getModelName = (modelId: string) => {
    switch (modelId) {
      case "llm1":
        return "LLM Model 1";
      case "llm2":
        return "LLM Model 2";
      case "llm3":
        return "LLM Model 3";
      default:
        return modelId;
    }
  };

  const processingRate = parseFloat(model.processingRate || "0");
  const accuracy = parseFloat(model.processingRate || "0");

  return (
    <Card className="bg-white dark:bg-gray-800 border-gray-200 dark:border-gray-700">
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle className="text-lg dark:text-white">{getModelName(model.modelId)}</CardTitle>
          <span className={`px-2 py-1 text-xs font-medium rounded-full capitalize ${getStatusColor(model.status)}`}>
            {model.status}
          </span>
        </div>
      </CardHeader>
      <CardContent>
        <div className="space-y-3">
          <div className="flex justify-between">
            <span className="text-sm text-gray-600 dark:text-gray-300">Processing Rate</span>
            <span className="text-sm font-medium text-gray-900 dark:text-white">{processingRate}%</span>
          </div>
          <Progress 
            value={processingRate} 
            className="w-full h-2"
          />
          <div className="flex justify-between text-sm">
            <span className="text-gray-600 dark:text-gray-300">Accuracy</span>
            <span className="font-medium text-gray-900 dark:text-white">{accuracy}%</span>
          </div>
          <div className="text-xs text-gray-500 dark:text-gray-400 bg-gray-50 dark:bg-gray-700 p-2 rounded">
            Latest: {model.lastHealthCheck && !isNaN(new Date(model.lastHealthCheck).getTime()) ? new Date(model.lastHealthCheck).toLocaleDateString() : 'Never'}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
