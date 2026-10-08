import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import { formatNumber } from "@/lib/clock";

export default function CostReductionChart() {
  const { data: chartData } = useQuery<{ labels: string[]; datasets: Array<{ data: number[] }> }>({
    queryKey: ["/api/chart/cost-reduction"],
  });

  const formatData = () => {
    if (!chartData || !chartData.labels || !chartData.datasets?.[0]?.data) return [];

    return chartData.labels.map((label: string, index: number) => ({
      month: label,
      threats: chartData.datasets[0].data[index],
    }));
  };

  const formatTooltipValue = (value: number) => {
    return `$${formatNumber(value)}`;
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Threat Detection Trends</CardTitle>
          <Select defaultValue="30days">
            <SelectTrigger className="w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="30days">Last 30 days</SelectItem>
              <SelectItem value="90days">Last 90 days</SelectItem>
              <SelectItem value="1year">Last year</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>
      <CardContent>
        <div className="h-64">
          {formatData().length === 0 ? (
            <div className="h-full flex items-center justify-center text-muted-foreground text-sm">No trend data available</div>
          ) : (
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={formatData()}>
              <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
              <XAxis 
                dataKey="month" 
                tick={{ fontSize: 12 }}
                axisLine={false}
              />
              <YAxis 
                tick={{ fontSize: 12 }}
                axisLine={false}
                tickFormatter={(value) => `${value}`}
              />
              <Tooltip 
                formatter={(value: number) => [value, "Threats Detected"]}
                labelStyle={{ color: '#374151' }}
                contentStyle={{ 
                  backgroundColor: 'white', 
                  border: '1px solid #e5e7eb',
                  borderRadius: '6px'
                }}
              />
              <Line 
                type="monotone" 
                dataKey="threats" 
                stroke="hsl(0, 84%, 60%)"
                strokeWidth={2}
                dot={{ fill: "hsl(0, 84%, 60%)", strokeWidth: 0, r: 4 }}
                activeDot={{ r: 6, stroke: "hsl(0, 84%, 60%)", strokeWidth: 2, fill: 'white' }}
              />
            </LineChart>
          </ResponsiveContainer>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
