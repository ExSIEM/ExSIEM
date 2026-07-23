import { useLocation } from "wouter";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Lightbulb, Settings, Users, Brain, Clock, TrendingUp } from "lucide-react";
import type { AiInsight } from "@shared/schema";

export default function InsightsPanel() {
  const [, setLocation] = useLocation();
  const { data: insights = [] } = useQuery<AiInsight[]>({
    queryKey: ["/api/insights"],
  });

  const getCategoryIcon = (category: string) => {
    switch (category) {
      case "threat_detection":
        return <Lightbulb className="text-red-600 text-sm w-4 h-4" />;
      case "incident_response":
        return <Settings className="text-orange-600 text-sm w-4 h-4" />;
      case "vulnerability_assessment":
        return <Users className="text-yellow-600 text-sm w-4 h-4" />;
      default:
        return <Brain className="text-gray-600 text-sm w-4 h-4" />;
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "bg-red-100 text-red-800";
      case "high":
        return "bg-orange-100 text-orange-800";
      case "medium":
        return "bg-yellow-100 text-yellow-800";
      case "low":
        return "bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200";
      default:
        return "bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200";
    }
  };

  const getModelName = (model: string) => {
    switch (model) {
      case "llm1":
        return "LLM Model 1";
      case "llm2":
        return "LLM Model 2";
      case "llm3":
        return "LLM Model 3";
      default:
        return model;
    }
  };

  const formatTimeAgo = (date: Date) => {
    const now = new Date();
    const ts = new Date(date).getTime();
    if (isNaN(ts)) return "—";
    const diffInHours = Math.floor((now.getTime() - ts) / (1000 * 60 * 60));

    if (diffInHours < 1) return "Less than 1 hour ago";
    if (diffInHours === 1) return "1 hour ago";
    return `${diffInHours} hours ago`;
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Recent Threat Insights</CardTitle>
          <button onClick={() => setLocation("/ai-analyst")} className="text-sm text-primary hover:text-primary/80">View All</button>
        </div>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {insights.map((insight) => (
            <div key={insight.id} className="p-4 bg-gray-50 dark:bg-gray-800/60 rounded-lg">
              <div className="flex items-start space-x-3">
                <div className="w-8 h-8 bg-purple-100 dark:bg-purple-900/40 rounded-full flex items-center justify-center flex-shrink-0">
                  {getCategoryIcon(insight.category)}
                </div>
                <div className="flex-1">
                  <div className="flex items-center space-x-2 mb-1">
                    <span className="text-sm font-medium text-gray-900 dark:text-gray-100 capitalize">
                      {insight.title}
                    </span>
                    <Badge className={`text-xs capitalize ${getSeverityColor(insight.severity)}`}>
                      {insight.severity} Severity
                    </Badge>
                  </div>
                  <p className="text-sm text-gray-600 dark:text-gray-300 mb-2">
                    {insight.description}
                  </p>
                  <div className="flex items-center space-x-4 text-xs text-gray-500 dark:text-gray-400">
                    <span className="flex items-center gap-1">
                      <Brain className="w-3 h-3" />
                      {getModelName(insight.aiModel)}
                    </span>
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3" />
                      {formatTimeAgo(insight.createdAt!)}
                    </span>
                    <span className="flex items-center gap-1">
                      <TrendingUp className="w-3 h-3" />
                      {parseFloat(insight.confidence)}% confidence
                    </span>
                  </div>
                </div>
              </div>
            </div>
          ))}
          
          {insights.length === 0 && (
            <div className="text-center py-8">
              <Brain className="w-12 h-12 text-gray-500 dark:text-gray-300 mx-auto mb-4" />
              <p className="text-gray-500 dark:text-gray-400">No insights available yet.</p>
              <p className="text-sm text-gray-500 dark:text-gray-400">Upload security logs to start generating threat insights.</p>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
