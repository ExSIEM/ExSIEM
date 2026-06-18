import { Card, CardContent } from "@/components/ui/card";
import { ArrowUp, ArrowDown } from "lucide-react";

interface MetricsCardProps {
  title: string;
  value: string;
  /** Optional real trend (e.g. "+12% vs last week"). Omit when there is no
   *  genuine comparison — don't fabricate one. */
  change?: string;
  positive?: boolean;
  /** Optional neutral context line (no arrow/color), e.g. "3 open". */
  subtitle?: string;
  icon: string;
}

export default function MetricsCard({ title, value, change, positive, subtitle, icon }: MetricsCardProps) {
  return (
    <Card className="bg-white dark:bg-gray-800 border-gray-200 dark:border-gray-700">
      <CardContent className="p-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-sm font-medium text-gray-600 dark:text-gray-300">{title}</p>
            <p className="text-2xl font-bold text-gray-900 dark:text-white">{value}</p>
            {change ? (
              <p className={`text-sm flex items-center ${positive ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                {positive ? (
                  <ArrowUp className="w-3 h-3 mr-1" />
                ) : (
                  <ArrowDown className="w-3 h-3 mr-1" />
                )}
                {change}
              </p>
            ) : subtitle ? (
              <p className="text-sm text-gray-500 dark:text-gray-400">{subtitle}</p>
            ) : null}
          </div>
          <div className="w-12 h-12 rounded-full flex items-center justify-center text-xl bg-gray-100 dark:bg-gray-700/40">
            {icon}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
