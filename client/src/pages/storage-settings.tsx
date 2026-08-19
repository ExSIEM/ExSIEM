import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { 
  Database, 
  Cloud, 
  HardDrive, 
  Server, 
  CheckCircle, 
  XCircle, 
  AlertTriangle, 
  RefreshCw,
  Shield,
  Archive,
  Zap,
  Settings,
  TestTube,
  Save,
  Info,
  Plus,
  Pencil,
  Trash2,
  Star,
  FolderOpen,
  FileText
} from "lucide-react";
import { SiGooglecloud } from "react-icons/si";
import SIEMNavigation from "@/components/SIEMNavigation";
import type { LogStorageConfig, LogStorageBucket } from "@shared/schema";
import { RoleGuard } from "@/components/RoleGuard";

type StorageBackend = "local" | "gcs" | "s3" | "azure_blob" | "minio";
type BucketRole = "hot" | "warm" | "cold" | "frozen" | "ingest" | "export" | "general";

interface StorageUsage {
  totalSize: number;
  hotTierSize: number;
  warmTierSize?: number;
  coldTierSize: number;
  archiveTierSize: number;
  objectCount: number;
  /** Logs across every tier: resident (hot/warm) rows + archived (cold/frozen) row counts. */
  totalLogCount?: number;
  hotTierLogs?: number;
  warmTierLogs?: number;
  coldTierLogs?: number;
  archiveTierLogs?: number;
  /** True when hot/warm bytes are prorated from the table's on-disk size (no per-row size exists). */
  residentEstimated?: boolean;
  compression?: {
    uncompressedBytes: number;
    compressedBytes: number;
    ratio: number | null;
  };
  dataStores?: Array<{
    key: string;
    label: string;
    rows: number;
    sizeBytes: number;
    estimated: boolean;
  }>;
  databaseSize?: number;
  lastCalculated: string;
}

interface BucketFormData {
  name: string;
  description: string;
  storageBackend: StorageBackend;
  bucketName: string;
  bucketRegion: string;
  basePath: string;
  customEndpoint: string;
  role: BucketRole;
  isPrimary: boolean;
  encryptionEnabled: boolean;
  compressionEnabled: boolean;
  retentionDays: number | null;
  gcpServiceAccountJson: string;
  awsAccessKeyId: string;
  awsSecretAccessKey: string;
  azureAccountName: string;
  azureAccountKey: string;
  azureTenantId: string;
  azureClientId: string;
  azureClientSecret: string;
  minioAccessKey: string;
  minioSecretKey: string;
}

const defaultBucketForm: BucketFormData = {
  name: '',
  description: '',
  storageBackend: 'gcs',
  bucketName: '',
  bucketRegion: '',
  basePath: '/logs',
  customEndpoint: '',
  role: 'general',
  isPrimary: false,
  encryptionEnabled: true,
  compressionEnabled: true,
  retentionDays: null,
  gcpServiceAccountJson: '',
  awsAccessKeyId: '',
  awsSecretAccessKey: '',
  azureAccountName: '',
  azureAccountKey: '',
  azureTenantId: '',
  azureClientId: '',
  azureClientSecret: '',
  minioAccessKey: '',
  minioSecretKey: '',
};

const formatCount = (n: number | null | undefined): string => (Number(n) || 0).toLocaleString();

const formatBytes = (bytes: number): string => {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
};

const StorageProviderCard = ({ 
  provider, 
  icon: Icon, 
  title, 
  description, 
  selected, 
  onClick 
}: { 
  provider: StorageBackend; 
  icon: any; 
  title: string; 
  description: string; 
  selected: boolean; 
  onClick: () => void;
}) => (
  <Card 
    className={`cursor-pointer transition-all hover:border-cyan-500/50 ${
      selected ? 'border-cyan-500 bg-cyan-500/10' : 'border-gray-700 bg-gray-900/50'
    }`}
    onClick={onClick}
    data-testid={`provider-card-${provider}`}
  >
    <CardContent className="p-4 flex items-center gap-4">
      <div className={`p-3 rounded-lg ${selected ? 'bg-cyan-500/20' : 'bg-gray-800'}`}>
        <Icon className={`h-6 w-6 ${selected ? 'text-cyan-400' : 'text-gray-400'}`} />
      </div>
      <div className="flex-1">
        <h3 className={`font-medium ${selected ? 'text-cyan-400' : 'text-white'}`}>{title}</h3>
        <p className="text-sm text-gray-400">{description}</p>
      </div>
      {selected && <CheckCircle className="h-5 w-5 text-cyan-400" />}
    </CardContent>
  </Card>
);

const getProviderIcon = (backend: string) => {
  switch (backend) {
    case 'gcs': return SiGooglecloud;
    case 's3': return Cloud;
    case 'azure_blob': return Cloud;
    case 'minio': return Server;
    default: return HardDrive;
  }
};

const getProviderName = (backend: string) => {
  switch (backend) {
    case 'gcs': return 'Google Cloud Storage';
    case 's3': return 'Amazon S3';
    case 'azure_blob': return 'Azure Blob Storage';
    case 'minio': return 'MinIO';
    default: return 'Local Storage';
  }
};

const getRoleBadgeColor = (role: string) => {
  switch (role) {
    case 'hot': return 'bg-green-500/20 text-green-400 border-green-500/30';
    case 'cold': return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
    case 'frozen': return 'bg-purple-500/20 text-purple-400 border-purple-500/30';
    case 'ingest': return 'bg-amber-500/20 text-amber-400 border-amber-500/30';
    case 'export': return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/30';
    case 'general': return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
    default: return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
  }
};

const getConnectionStatusBadge = (status: string | null) => {
  if (status === 'connected') {
    return <Badge className="bg-green-500/20 text-green-400 border-green-500/30"><CheckCircle className="h-3 w-3 mr-1" /> Connected</Badge>;
  } else if (status === 'failed') {
    return <Badge className="bg-red-500/20 text-red-400 border-red-500/30"><XCircle className="h-3 w-3 mr-1" /> Failed</Badge>;
  } else if (status === 'expired') {
    return <Badge className="bg-yellow-500/20 text-yellow-400 border-yellow-500/30"><AlertTriangle className="h-3 w-3 mr-1" /> Expired</Badge>;
  }
  return <Badge className="bg-gray-500/20 text-gray-400 border-gray-500/30"><Info className="h-3 w-3 mr-1" /> Untested</Badge>;
};

export default function StorageSettingsPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [testing, setTesting] = useState<string | null>(null);
  const [editingBucket, setEditingBucket] = useState<LogStorageBucket | null>(null);
  const [bucketDialogOpen, setBucketDialogOpen] = useState(false);
  const [bucketForm, setBucketForm] = useState<BucketFormData>(defaultBucketForm);
  const [globalFormData, setGlobalFormData] = useState({
    encryptionEnabled: true,
    encryptionAlgorithm: 'aes-256-gcm',
    keyRotationDays: 90,
    clientSideEncryption: true,
    compressionEnabled: true,
    compressionLevel: 3,
    hotRetentionDays: 7,
    coldRetentionDays: 90,
    archiveRetentionDays: 365,
    autoTierEnabled: true,
    storageFormat: 'parquet',
    maxFileSize: 134217728,
  });

  const { data: config, isLoading: configLoading, isError: configError } = useQuery<LogStorageConfig>({
    queryKey: ["/api/storage/config"],
  });

  const { data: buckets = [], isLoading: bucketsLoading } = useQuery<LogStorageBucket[]>({
    queryKey: ["/api/storage/buckets"],
  });

  const { data: usage } = useQuery<StorageUsage>({
    queryKey: ["/api/storage/usage"],
  });

  useEffect(() => {
    if (config) {
      setGlobalFormData({
        encryptionEnabled: config.encryptionEnabled ?? true,
        encryptionAlgorithm: config.encryptionAlgorithm || 'aes-256-gcm',
        keyRotationDays: config.keyRotationDays || 90,
        clientSideEncryption: config.clientSideEncryption ?? true,
        compressionEnabled: config.compressionEnabled ?? true,
        compressionLevel: config.compressionLevel || 3,
        hotRetentionDays: config.hotRetentionDays || 7,
        coldRetentionDays: config.coldRetentionDays || 90,
        archiveRetentionDays: config.archiveRetentionDays || 365,
        autoTierEnabled: config.autoTierEnabled ?? true,
        storageFormat: config.storageFormat || 'parquet',
        maxFileSize: config.maxFileSize || 134217728,
      });
    }
  }, [config]);

  const saveGlobalMutation = useMutation({
    mutationFn: async (data: typeof globalFormData) => {
      return apiJson<LogStorageConfig>("/api/storage/config", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/storage/config"] });
      toast({
        title: "Configuration Saved",
        description: "Global storage settings have been updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to save storage configuration",
        variant: "destructive",
      });
    },
  });

  const createBucketMutation = useMutation({
    mutationFn: async (data: BucketFormData) => {
      return apiJson<LogStorageBucket>("/api/storage/buckets", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/storage/buckets"] });
      setBucketDialogOpen(false);
      setBucketForm(defaultBucketForm);
      toast({
        title: "Bucket Created",
        description: "Storage bucket has been added successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create storage bucket",
        variant: "destructive",
      });
    },
  });

  const updateBucketMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<BucketFormData> }) => {
      return apiJson<LogStorageBucket>(`/api/storage/buckets/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/storage/buckets"] });
      setBucketDialogOpen(false);
      setEditingBucket(null);
      setBucketForm(defaultBucketForm);
      toast({
        title: "Bucket Updated",
        description: "Storage bucket has been updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to update storage bucket",
        variant: "destructive",
      });
    },
  });

  const deleteBucketMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/storage/buckets/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/storage/buckets"] });
      toast({
        title: "Bucket Deleted",
        description: "Storage bucket has been removed",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to delete storage bucket",
        variant: "destructive",
      });
    },
  });

  const testBucketMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson<{ success: boolean; message: string }>(`/api/storage/buckets/${id}/test`, "POST");
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/storage/buckets"] });
      if (data?.success) {
        toast({
          title: "Connection Successful",
          description: data.message,
        });
      } else {
        toast({
          title: "Connection Failed",
          description: data?.message || "Unknown error",
          variant: "destructive",
        });
      }
      setTesting(null);
    },
    onError: (error: any) => {
      toast({
        title: "Test Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
      setTesting(null);
    },
  });

  const handleTestBucket = (id: string) => {
    setTesting(id);
    testBucketMutation.mutate(id);
  };

  const handleOpenAddDialog = () => {
    setEditingBucket(null);
    setBucketForm(defaultBucketForm);
    setBucketDialogOpen(true);
  };

  const handleOpenEditDialog = (bucket: LogStorageBucket) => {
    setEditingBucket(bucket);
    setBucketForm({
      name: bucket.name || '',
      description: bucket.description || '',
      storageBackend: (bucket.storageBackend as StorageBackend) || 'gcs',
      bucketName: bucket.bucketName || '',
      bucketRegion: bucket.bucketRegion || '',
      basePath: bucket.basePath || '/logs',
      customEndpoint: bucket.customEndpoint || '',
      role: (bucket.role as BucketRole) || 'general',
      isPrimary: bucket.isPrimary || false,
      encryptionEnabled: bucket.encryptionEnabled ?? true,
      compressionEnabled: bucket.compressionEnabled ?? true,
      retentionDays: bucket.retentionDays || null,
      gcpServiceAccountJson: '',
      awsAccessKeyId: '',
      awsSecretAccessKey: '',
      azureAccountName: bucket.azureAccountName || '',
      azureAccountKey: '',
      azureTenantId: bucket.azureTenantId || '',
      azureClientId: bucket.azureClientId || '',
      azureClientSecret: '',
      minioAccessKey: '',
      minioSecretKey: '',
    });
    setBucketDialogOpen(true);
  };

  const handleSaveBucket = () => {
    if (editingBucket) {
      updateBucketMutation.mutate({ id: editingBucket.id, data: bucketForm });
    } else {
      createBucketMutation.mutate(bucketForm);
    }
  };

  const handleSaveGlobal = () => {
    saveGlobalMutation.mutate(globalFormData);
  };

  const isLoading = configLoading || bucketsLoading;

  if (configError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load storage settings. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
        <SIEMNavigation title="Storage Settings" icon={Database} />
        <main className="container mx-auto px-4 py-6">
          <div className="flex items-center justify-center h-64">
            <RefreshCw className="h-8 w-8 text-cyan-400 animate-spin" />
          </div>
        </main>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <SIEMNavigation title="Storage Settings" icon={Database} />
      <main className="container mx-auto px-4 py-6">
        <div className="max-w-6xl mx-auto space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-semibold text-gray-900 dark:text-white" data-testid="page-title">Storage Settings</h1>
              <p className="text-gray-500 dark:text-gray-400 mt-1">Manage storage buckets and global policies for log data</p>
            </div>
          </div>

          {usage && (
            <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-4">
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <FileText className="h-8 w-8 text-amber-400" />
                    <div>
                      <p className="text-sm text-gray-400">Total Logs</p>
                      <p className="text-xl font-bold text-white" data-testid="text-total-logs">{formatCount(usage.totalLogCount)}</p>
                      <p className="text-xs text-gray-500">across all tiers</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Database className="h-8 w-8 text-cyan-400" />
                    <div>
                      <p className="text-sm text-gray-400">Total Storage</p>
                      <p className="text-xl font-bold text-white" data-testid="text-total-storage">{formatBytes(usage.totalSize)}</p>
                      {usage.residentEstimated && <p className="text-xs text-gray-500">hot/warm estimated</p>}
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Zap className="h-8 w-8 text-green-400" />
                    <div>
                      <p className="text-sm text-gray-400">Hot Tier{usage.residentEstimated ? ' (est.)' : ''}</p>
                      <p className="text-xl font-bold text-white" data-testid="text-hot-tier">{formatBytes(usage.hotTierSize)}</p>
                      <p className="text-xs text-gray-500" data-testid="text-hot-tier-logs">{formatCount(usage.hotTierLogs)} logs</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Server className="h-8 w-8 text-yellow-400" />
                    <div>
                      <p className="text-sm text-gray-400">Warm Tier{usage.residentEstimated ? ' (est.)' : ''}</p>
                      <p className="text-xl font-bold text-white" data-testid="text-warm-tier">{formatBytes(usage.warmTierSize ?? 0)}</p>
                      <p className="text-xs text-gray-500" data-testid="text-warm-tier-logs">{formatCount(usage.warmTierLogs)} logs</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <HardDrive className="h-8 w-8 text-blue-400" />
                    <div>
                      <p className="text-sm text-gray-400">Cold Tier</p>
                      <p className="text-xl font-bold text-white" data-testid="text-cold-tier">{formatBytes(usage.coldTierSize)}</p>
                      <p className="text-xs text-gray-500" data-testid="text-cold-tier-logs">{formatCount(usage.coldTierLogs)} logs</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Archive className="h-8 w-8 text-purple-400" />
                    <div>
                      <p className="text-sm text-gray-400">Archive</p>
                      <p className="text-xl font-bold text-white" data-testid="text-archive-tier">{formatBytes(usage.archiveTierSize)}</p>
                      <p className="text-xs text-gray-500" data-testid="text-archive-tier-logs">{formatCount(usage.archiveTierLogs)} logs</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-gray-900/50 border-gray-800">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <RefreshCw className="h-8 w-8 text-teal-400" />
                    <div>
                      <p className="text-sm text-gray-400">Compression</p>
                      <p className="text-xl font-bold text-white" data-testid="text-compression-ratio">
                        {usage.compression?.ratio != null ? `${usage.compression.ratio.toFixed(1)}×` : '—'}
                      </p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {usage?.dataStores && usage.dataStores.length > 0 && (
            <Card className="bg-gray-900/50 border-gray-800">
              <CardHeader className="pb-2">
                <CardTitle className="text-base text-white">Case &amp; Intel Data Stores</CardTitle>
                <CardDescription className="text-gray-400">
                  Estimated database footprint of offenses, alerts, artifacts and IOC entries
                  (governed by their own retention policies)
                  {usage.databaseSize != null ? ` — ${formatBytes(usage.databaseSize)} total` : ''}
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  {usage.dataStores.map((store) => (
                    <div key={store.key} className="rounded-md border border-gray-800 p-3">
                      <p className="text-sm text-gray-400">{store.label}</p>
                      <p className="text-lg font-bold text-white" data-testid={`text-store-${store.key}`}>
                        {formatBytes(store.sizeBytes)}{store.estimated ? ' (est.)' : ''}
                      </p>
                      <p className="text-xs text-gray-500">{store.rows.toLocaleString()} rows</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          <Tabs defaultValue="buckets" className="space-y-6">
            <TabsList className="bg-gray-100 dark:bg-gray-900 border border-gray-200 dark:border-gray-800">
              <TabsTrigger value="buckets" className="text-gray-700 dark:text-gray-300 data-[state=active]:text-gray-900 dark:data-[state=active]:text-white" data-testid="tab-buckets">
                <FolderOpen className="h-4 w-4 mr-2" />
                Storage Buckets
              </TabsTrigger>
              <TabsTrigger value="security" className="text-gray-700 dark:text-gray-300 data-[state=active]:text-gray-900 dark:data-[state=active]:text-white" data-testid="tab-security">
                <Shield className="h-4 w-4 mr-2" />
                Security & Encryption
              </TabsTrigger>
              <TabsTrigger value="tiering" className="text-gray-700 dark:text-gray-300 data-[state=active]:text-gray-900 dark:data-[state=active]:text-white" data-testid="tab-tiering">
                <Archive className="h-4 w-4 mr-2" />
                Tiering & Retention
              </TabsTrigger>
              <TabsTrigger value="format" className="text-gray-700 dark:text-gray-300 data-[state=active]:text-gray-900 dark:data-[state=active]:text-white" data-testid="tab-format">
                <Settings className="h-4 w-4 mr-2" />
                Storage Format
              </TabsTrigger>
            </TabsList>

            <TabsContent value="buckets" className="space-y-6">
              <Card className="bg-gray-900/50 border-gray-800">
                <CardHeader className="flex flex-row items-center justify-between">
                  <div>
                    <CardTitle className="text-white">Storage Buckets</CardTitle>
                    <CardDescription>Configure multiple cloud storage destinations for log data tiering</CardDescription>
                  </div>
                  <Dialog open={bucketDialogOpen} onOpenChange={setBucketDialogOpen}>
                    <DialogTrigger asChild>
                      <Button onClick={handleOpenAddDialog} className="bg-cyan-600 hover:bg-cyan-700" data-testid="button-add-bucket">
                        <Plus className="h-4 w-4 mr-2" />
                        Add Bucket
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="max-w-2xl bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800 max-h-[90vh] overflow-y-auto">
                      <DialogHeader>
                        <DialogTitle className="text-gray-900 dark:text-white">{editingBucket ? 'Edit Storage Bucket' : 'Add Storage Bucket'}</DialogTitle>
                        <DialogDescription>Configure a cloud storage bucket for log data</DialogDescription>
                      </DialogHeader>
                      
                      <div className="space-y-4 py-4">
                        <div className="grid grid-cols-2 gap-4">
                          <div className="space-y-2">
                            <Label htmlFor="bucket-name" className="text-gray-700 dark:text-gray-300">Display Name</Label>
                            <Input
                              id="bucket-name"
                              value={bucketForm.name}
                              onChange={(e) => setBucketForm(prev => ({ ...prev, name: e.target.value }))}
                              placeholder="Production Hot Storage"
                              className="bg-gray-800 border-gray-700 text-white"
                              data-testid="input-bucket-display-name"
                            />
                          </div>
                          <div className="space-y-2">
                            <Label htmlFor="bucket-role" className="text-gray-700 dark:text-gray-300">Role / Purpose</Label>
                            <Select
                              value={bucketForm.role}
                              onValueChange={(value) => setBucketForm(prev => ({ ...prev, role: value as BucketRole }))}
                            >
                              <SelectTrigger className="bg-gray-800 border-gray-700 text-white" data-testid="select-bucket-role">
                                <SelectValue placeholder="Select role" />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="hot">Hot Tier (Fast Access)</SelectItem>
                                <SelectItem value="warm">Warm Tier (Moderate Access)</SelectItem>
                                <SelectItem value="cold">Cold Tier (Infrequent)</SelectItem>
                                <SelectItem value="frozen">Frozen Tier (Long-term Archive)</SelectItem>
                                <SelectItem value="ingest">Ingest (Data Landing)</SelectItem>
                                <SelectItem value="export">Export (Reports/Backups)</SelectItem>
                                <SelectItem value="general">General Purpose</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                        </div>

                        <div className="space-y-2">
                          <Label htmlFor="bucket-description" className="text-gray-700 dark:text-gray-300">Description</Label>
                          <Input
                            id="bucket-description"
                            value={bucketForm.description}
                            onChange={(e) => setBucketForm(prev => ({ ...prev, description: e.target.value }))}
                            placeholder="Primary storage for hot-tier security logs"
                            className="bg-gray-800 border-gray-700 text-white"
                            data-testid="input-bucket-description"
                          />
                        </div>

                        <div className="space-y-2">
                          <Label className="text-gray-700 dark:text-gray-300">Storage Provider</Label>
                          <div className="grid grid-cols-3 gap-2">
                            {(['gcs', 's3', 'azure_blob', 'minio', 'local'] as StorageBackend[]).map((provider) => {
                              const Icon = getProviderIcon(provider);
                              return (
                                <Button
                                  key={provider}
                                  type="button"
                                  variant={bucketForm.storageBackend === provider ? "default" : "outline"}
                                  className={`justify-start ${bucketForm.storageBackend === provider ? 'bg-cyan-600' : 'bg-gray-800 border-gray-700'}`}
                                  onClick={() => setBucketForm(prev => ({ ...prev, storageBackend: provider }))}
                                  data-testid={`button-provider-${provider}`}
                                >
                                  <Icon className="h-4 w-4 mr-2" />
                                  {getProviderName(provider).split(' ')[0]}
                                </Button>
                              );
                            })}
                          </div>
                        </div>

                        {bucketForm.storageBackend !== 'local' && (
                          <>
                            <div className="grid grid-cols-2 gap-4">
                              <div className="space-y-2">
                                <Label htmlFor="cloud-bucket-name" className="text-gray-700 dark:text-gray-300">
                                  {bucketForm.storageBackend === 'azure_blob' ? 'Container Name' : 'Bucket Name'}
                                </Label>
                                <Input
                                  id="cloud-bucket-name"
                                  value={bucketForm.bucketName}
                                  onChange={(e) => setBucketForm(prev => ({ ...prev, bucketName: e.target.value }))}
                                  placeholder={bucketForm.storageBackend === 'azure_blob' ? 'my-container' : 'my-bucket'}
                                  className="bg-gray-800 border-gray-700 text-white"
                                  data-testid="input-cloud-bucket-name"
                                />
                              </div>
                              <div className="space-y-2">
                                <Label htmlFor="bucket-region" className="text-gray-700 dark:text-gray-300">Region</Label>
                                <Select
                                  value={bucketForm.bucketRegion}
                                  onValueChange={(value) => setBucketForm(prev => ({ ...prev, bucketRegion: value }))}
                                >
                                  <SelectTrigger className="bg-gray-800 border-gray-700 text-white" data-testid="select-bucket-region">
                                    <SelectValue placeholder="Select region" />
                                  </SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="us-east-1">US East (N. Virginia)</SelectItem>
                                    <SelectItem value="us-west-2">US West (Oregon)</SelectItem>
                                    <SelectItem value="eu-west-1">EU (Ireland)</SelectItem>
                                    <SelectItem value="eu-central-1">EU (Frankfurt)</SelectItem>
                                    <SelectItem value="ap-southeast-1">Asia Pacific (Singapore)</SelectItem>
                                    <SelectItem value="ap-northeast-1">Asia Pacific (Tokyo)</SelectItem>
                                  </SelectContent>
                                </Select>
                              </div>
                            </div>

                            <div className="grid grid-cols-2 gap-4">
                              <div className="space-y-2">
                                <Label htmlFor="bucket-base-path" className="text-gray-700 dark:text-gray-300">Base Path</Label>
                                <Input
                                  id="bucket-base-path"
                                  value={bucketForm.basePath}
                                  onChange={(e) => setBucketForm(prev => ({ ...prev, basePath: e.target.value }))}
                                  placeholder="/logs"
                                  className="bg-gray-800 border-gray-700 text-white"
                                  data-testid="input-bucket-base-path"
                                />
                              </div>
                              {bucketForm.storageBackend === 'minio' && (
                                <div className="space-y-2">
                                  <Label htmlFor="bucket-endpoint" className="text-gray-700 dark:text-gray-300">Custom Endpoint</Label>
                                  <Input
                                    id="bucket-endpoint"
                                    value={bucketForm.customEndpoint}
                                    onChange={(e) => setBucketForm(prev => ({ ...prev, customEndpoint: e.target.value }))}
                                    placeholder="https://minio.example.com:9000"
                                    className="bg-gray-800 border-gray-700 text-white"
                                    data-testid="input-bucket-endpoint"
                                  />
                                </div>
                              )}
                            </div>

                            <div className="border-t border-gray-700 pt-4">
                              <h4 className="text-sm font-medium text-gray-900 dark:text-white mb-3">Credentials</h4>
                              
                              {bucketForm.storageBackend === 'gcs' && (
                                <div className="space-y-2">
                                  <Label htmlFor="gcp-credentials" className="text-gray-700 dark:text-gray-300">Service Account JSON</Label>
                                  <Textarea
                                    id="gcp-credentials"
                                    value={bucketForm.gcpServiceAccountJson}
                                    onChange={(e) => setBucketForm(prev => ({ ...prev, gcpServiceAccountJson: e.target.value }))}
                                    placeholder='Paste your service account JSON here...'
                                    className="bg-gray-800 border-gray-700 text-white font-mono text-sm h-24"
                                    data-testid="input-gcp-credentials"
                                  />
                                  {editingBucket && <p className="text-xs text-gray-500 dark:text-gray-400">Leave blank to keep existing credentials</p>}
                                </div>
                              )}

                              {bucketForm.storageBackend === 's3' && (
                                <div className="grid grid-cols-2 gap-4">
                                  <div className="space-y-2">
                                    <Label htmlFor="aws-key" className="text-gray-700 dark:text-gray-300">Access Key ID</Label>
                                    <Input
                                      id="aws-key"
                                      type="password"
                                      value={bucketForm.awsAccessKeyId}
                                      onChange={(e) => setBucketForm(prev => ({ ...prev, awsAccessKeyId: e.target.value }))}
                                      placeholder="AKIA..."
                                      className="bg-gray-800 border-gray-700 text-white"
                                      data-testid="input-aws-key"
                                    />
                                  </div>
                                  <div className="space-y-2">
                                    <Label htmlFor="aws-secret" className="text-gray-700 dark:text-gray-300">Secret Access Key</Label>
                                    <Input
                                      id="aws-secret"
                                      type="password"
                                      value={bucketForm.awsSecretAccessKey}
                                      onChange={(e) => setBucketForm(prev => ({ ...prev, awsSecretAccessKey: e.target.value }))}
                                      placeholder="••••••••"
                                      className="bg-gray-800 border-gray-700 text-white"
                                      data-testid="input-aws-secret"
                                    />
                                  </div>
                                </div>
                              )}

                              {bucketForm.storageBackend === 'azure_blob' && (
                                <div className="space-y-4">
                                  <div className="grid grid-cols-2 gap-4">
                                    <div className="space-y-2">
                                      <Label htmlFor="azure-account" className="text-gray-700 dark:text-gray-300">Storage Account Name</Label>
                                      <Input
                                        id="azure-account"
                                        value={bucketForm.azureAccountName}
                                        onChange={(e) => setBucketForm(prev => ({ ...prev, azureAccountName: e.target.value }))}
                                        placeholder="mystorageaccount"
                                        className="bg-gray-800 border-gray-700 text-white"
                                        data-testid="input-azure-account"
                                      />
                                    </div>
                                    <div className="space-y-2">
                                      <Label htmlFor="azure-key" className="text-gray-700 dark:text-gray-300">Account Key</Label>
                                      <Input
                                        id="azure-key"
                                        type="password"
                                        value={bucketForm.azureAccountKey}
                                        onChange={(e) => setBucketForm(prev => ({ ...prev, azureAccountKey: e.target.value }))}
                                        placeholder="••••••••"
                                        className="bg-gray-800 border-gray-700 text-white"
                                        data-testid="input-azure-key"
                                      />
                                    </div>
                                  </div>
                                </div>
                              )}

                              {bucketForm.storageBackend === 'minio' && (
                                <div className="grid grid-cols-2 gap-4">
                                  <div className="space-y-2">
                                    <Label htmlFor="minio-access" className="text-gray-700 dark:text-gray-300">Access Key</Label>
                                    <Input
                                      id="minio-access"
                                      type="password"
                                      value={bucketForm.minioAccessKey}
                                      onChange={(e) => setBucketForm(prev => ({ ...prev, minioAccessKey: e.target.value }))}
                                      placeholder="minioadmin"
                                      className="bg-gray-800 border-gray-700 text-white"
                                      data-testid="input-minio-access"
                                    />
                                  </div>
                                  <div className="space-y-2">
                                    <Label htmlFor="minio-secret" className="text-gray-700 dark:text-gray-300">Secret Key</Label>
                                    <Input
                                      id="minio-secret"
                                      type="password"
                                      value={bucketForm.minioSecretKey}
                                      onChange={(e) => setBucketForm(prev => ({ ...prev, minioSecretKey: e.target.value }))}
                                      placeholder="••••••••"
                                      className="bg-gray-800 border-gray-700 text-white"
                                      data-testid="input-minio-secret"
                                    />
                                  </div>
                                </div>
                              )}
                            </div>
                          </>
                        )}

                        <div className="border-t border-gray-700 pt-4 space-y-4">
                          <div className="flex items-center justify-between">
                            <div>
                              <Label className="text-gray-900 dark:text-white">Primary Bucket</Label>
                              <p className="text-sm text-gray-500 dark:text-gray-400">Make this the default bucket for this role</p>
                            </div>
                            <Switch
                              checked={bucketForm.isPrimary}
                              onCheckedChange={(checked) => setBucketForm(prev => ({ ...prev, isPrimary: checked }))}
                              data-testid="switch-primary-bucket"
                            />
                          </div>
                          <div className="flex items-center justify-between">
                            <div>
                              <Label className="text-gray-900 dark:text-white">Enable Encryption</Label>
                              <p className="text-sm text-gray-500 dark:text-gray-400">Encrypt data stored in this bucket</p>
                            </div>
                            <Switch
                              checked={bucketForm.encryptionEnabled}
                              onCheckedChange={(checked) => setBucketForm(prev => ({ ...prev, encryptionEnabled: checked }))}
                              data-testid="switch-bucket-encryption"
                            />
                          </div>
                          <div className="flex items-center justify-between">
                            <div>
                              <Label className="text-gray-900 dark:text-white">Enable Compression</Label>
                              <p className="text-sm text-gray-500 dark:text-gray-400">Compress data before storage</p>
                            </div>
                            <Switch
                              checked={bucketForm.compressionEnabled}
                              onCheckedChange={(checked) => setBucketForm(prev => ({ ...prev, compressionEnabled: checked }))}
                              data-testid="switch-bucket-compression"
                            />
                          </div>
                        </div>
                      </div>

                      <DialogFooter>
                        <Button variant="outline" onClick={() => setBucketDialogOpen(false)} className="border-gray-700">
                          Cancel
                        </Button>
                        <Button 
                          onClick={handleSaveBucket} 
                          className="bg-cyan-600 hover:bg-cyan-700"
                          disabled={createBucketMutation.isPending || updateBucketMutation.isPending}
                          data-testid="button-save-bucket"
                        >
                          <Save className="h-4 w-4 mr-2" />
                          {createBucketMutation.isPending || updateBucketMutation.isPending ? 'Saving...' : 'Save Bucket'}
                        </Button>
                      </DialogFooter>
                    </DialogContent>
                  </Dialog>
                </CardHeader>
                <CardContent>
                  {buckets.length === 0 ? (
                    <div className="text-center py-12">
                      <FolderOpen className="h-12 w-12 text-gray-600 mx-auto mb-4" />
                      <h3 className="text-lg font-medium text-white mb-2">No storage buckets configured</h3>
                      <p className="text-gray-400 mb-4">Add a cloud storage bucket to start archiving logs</p>
                      <Button onClick={handleOpenAddDialog} className="bg-cyan-600 hover:bg-cyan-700">
                        <Plus className="h-4 w-4 mr-2" />
                        Add Your First Bucket
                      </Button>
                    </div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow className="border-gray-800">
                          <TableHead className="text-gray-400">Name</TableHead>
                          <TableHead className="text-gray-400">Provider</TableHead>
                          <TableHead className="text-gray-400">Bucket/Container</TableHead>
                          <TableHead className="text-gray-400">Role</TableHead>
                          <TableHead className="text-gray-400">Status</TableHead>
                          <TableHead className="text-gray-400 text-right">Actions</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {buckets.map((bucket) => {
                          const Icon = getProviderIcon(bucket.storageBackend);
                          return (
                            <TableRow key={bucket.id} className="border-gray-800" data-testid={`row-bucket-${bucket.id}`}>
                              <TableCell className="text-white font-medium">
                                <div className="flex items-center gap-2">
                                  {bucket.isPrimary && <Star className="h-4 w-4 text-yellow-400" />}
                                  {bucket.name}
                                </div>
                              </TableCell>
                              <TableCell>
                                <div className="flex items-center gap-2 text-gray-300">
                                  <Icon className="h-4 w-4" />
                                  {getProviderName(bucket.storageBackend)}
                                </div>
                              </TableCell>
                              <TableCell className="text-gray-300 font-mono text-sm">
                                {bucket.bucketName}
                              </TableCell>
                              <TableCell>
                                <Badge className={getRoleBadgeColor(bucket.role)}>
                                  {bucket.role}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                {getConnectionStatusBadge(bucket.connectionStatus)}
                              </TableCell>
                              <TableCell className="text-right">
                                <div className="flex justify-end gap-2">
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => handleTestBucket(bucket.id)}
                                    disabled={testing === bucket.id}
                                    className="text-gray-400 hover:text-white"
                                    data-testid={`button-test-${bucket.id}`}
                                  >
                                    {testing === bucket.id ? (
                                      <RefreshCw className="h-4 w-4 animate-spin" />
                                    ) : (
                                      <TestTube className="h-4 w-4" />
                                    )}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => handleOpenEditDialog(bucket)}
                                    className="text-gray-400 hover:text-white"
                                    data-testid={`button-edit-${bucket.id}`}
                                    aria-label="Edit storage bucket"
                                    title="Edit bucket"
                                  >
                                    <Pencil className="h-4 w-4" />
                                  </Button>
                                  <AlertDialog>
                                    <AlertDialogTrigger asChild>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="text-gray-400 hover:text-red-400"
                                        data-testid={`button-delete-${bucket.id}`}
                                        aria-label="Delete storage bucket"
                                        title="Delete bucket"
                                      >
                                        <Trash2 className="h-4 w-4" />
                                      </Button>
                                    </AlertDialogTrigger>
                                    <AlertDialogContent className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
                                      <AlertDialogHeader>
                                        <AlertDialogTitle className="text-gray-900 dark:text-white">Delete Storage Bucket</AlertDialogTitle>
                                        <AlertDialogDescription>
                                          Are you sure you want to delete "{bucket.name}"? This will not delete the actual cloud bucket, 
                                          but will remove it from the system configuration.
                                        </AlertDialogDescription>
                                      </AlertDialogHeader>
                                      <AlertDialogFooter>
                                        <AlertDialogCancel className="border-gray-700">Cancel</AlertDialogCancel>
                                        <AlertDialogAction
                                          onClick={() => deleteBucketMutation.mutate(bucket.id)}
                                          disabled={deleteBucketMutation.isPending && deleteBucketMutation.variables === bucket.id}
                                          className="bg-red-600 hover:bg-red-700"
                                        >
                                          {deleteBucketMutation.isPending && deleteBucketMutation.variables === bucket.id ? "Deleting…" : "Delete"}
                                        </AlertDialogAction>
                                      </AlertDialogFooter>
                                    </AlertDialogContent>
                                  </AlertDialog>
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="security" className="space-y-6">
              <Card className="bg-gray-900/50 border-gray-800">
                <CardHeader className="flex flex-row items-center justify-between">
                  <div>
                    <CardTitle className="text-white flex items-center gap-2">
                      <Shield className="h-5 w-5 text-cyan-400" />
                      Global Encryption Settings
                    </CardTitle>
                    <CardDescription>Configure default encryption for all log data at rest</CardDescription>
                  </div>
                  <Button 
                    onClick={handleSaveGlobal}
                    disabled={saveGlobalMutation.isPending}
                    className="bg-cyan-600 hover:bg-cyan-700"
                    data-testid="button-save-global-security"
                  >
                    <Save className="h-4 w-4 mr-2" />
                    {saveGlobalMutation.isPending ? 'Saving...' : 'Save Settings'}
                  </Button>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <Label className="text-white">Enable Encryption</Label>
                      <p className="text-sm text-gray-400">Encrypt all log data before storage</p>
                    </div>
                    <Switch
                      checked={globalFormData.encryptionEnabled}
                      onCheckedChange={(checked) => setGlobalFormData(prev => ({ ...prev, encryptionEnabled: checked }))}
                      data-testid="switch-encryption"
                    />
                  </div>

                  {globalFormData.encryptionEnabled && (
                    <>
                      <div className="flex items-center justify-between">
                        <div>
                          <Label className="text-white">Client-Side Encryption</Label>
                          <p className="text-sm text-gray-400">Encrypt data before uploading to cloud</p>
                        </div>
                        <Switch
                          checked={globalFormData.clientSideEncryption}
                          onCheckedChange={(checked) => setGlobalFormData(prev => ({ ...prev, clientSideEncryption: checked }))}
                          data-testid="switch-client-side-encryption"
                        />
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div className="space-y-2">
                          <Label htmlFor="encryptionAlgorithm" className="text-gray-700 dark:text-gray-300">Encryption Algorithm</Label>
                          <Select
                            value={globalFormData.encryptionAlgorithm}
                            onValueChange={(value) => setGlobalFormData(prev => ({ ...prev, encryptionAlgorithm: value }))}
                          >
                            <SelectTrigger className="bg-gray-800 border-gray-700 text-white" data-testid="select-encryption-algorithm">
                              <SelectValue placeholder="Select algorithm" />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="aes-256-gcm">AES-256-GCM (Recommended)</SelectItem>
                              <SelectItem value="aes-256-cbc">AES-256-CBC</SelectItem>
                              <SelectItem value="chacha20-poly1305">ChaCha20-Poly1305</SelectItem>
                            </SelectContent>
                          </Select>
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="keyRotationDays" className="text-gray-700 dark:text-gray-300">Key Rotation (days)</Label>
                          <NumberInput
                            id="keyRotationDays"
                            min={1}
                            max={3650}
                            fallback={90}
                            value={globalFormData.keyRotationDays}
                            onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, keyRotationDays: v }))}
                            className="bg-gray-800 border-gray-700 text-white"
                            data-testid="input-key-rotation"
                          />
                        </div>
                      </div>
                    </>
                  )}

                  <div className="flex items-center justify-between border-t border-gray-700 pt-4">
                    <div>
                      <Label className="text-white">Enable Compression</Label>
                      <p className="text-sm text-gray-400">Compress data before storage to reduce costs</p>
                    </div>
                    <Switch
                      checked={globalFormData.compressionEnabled}
                      onCheckedChange={(checked) => setGlobalFormData(prev => ({ ...prev, compressionEnabled: checked }))}
                      data-testid="switch-compression"
                    />
                  </div>

                  {globalFormData.compressionEnabled && (
                    <div className="space-y-2">
                      <Label htmlFor="compressionLevel" className="text-gray-700 dark:text-gray-300">Compression Level (1-9)</Label>
                      <NumberInput
                        id="compressionLevel"
                        min={1}
                        max={9}
                        fallback={3}
                        value={globalFormData.compressionLevel}
                        onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, compressionLevel: v }))}
                        className="bg-gray-800 border-gray-700 text-white w-32"
                        data-testid="input-compression-level"
                      />
                      <p className="text-xs text-gray-500 dark:text-gray-400">Higher = better compression, slower processing</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="tiering" className="space-y-6">
              <Card className="bg-gray-900/50 border-gray-800">
                <CardHeader className="flex flex-row items-center justify-between">
                  <div>
                    <CardTitle className="text-white flex items-center gap-2">
                      <Archive className="h-5 w-5 text-cyan-400" />
                      Storage Tiering
                    </CardTitle>
                    <CardDescription>Configure automatic data tiering and retention policies</CardDescription>
                  </div>
                  <Button 
                    onClick={handleSaveGlobal}
                    disabled={saveGlobalMutation.isPending}
                    className="bg-cyan-600 hover:bg-cyan-700"
                    data-testid="button-save-global-tiering"
                  >
                    <Save className="h-4 w-4 mr-2" />
                    {saveGlobalMutation.isPending ? 'Saving...' : 'Save Settings'}
                  </Button>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <Label className="text-white">Automatic Tiering</Label>
                      <p className="text-sm text-gray-400">Automatically move data between storage tiers based on age</p>
                    </div>
                    <Switch
                      checked={globalFormData.autoTierEnabled}
                      onCheckedChange={(checked) => setGlobalFormData(prev => ({ ...prev, autoTierEnabled: checked }))}
                      data-testid="switch-auto-tier"
                    />
                  </div>

                  <div className="grid grid-cols-3 gap-4">
                    <Card className="bg-gray-800/50 border-gray-700">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-2 mb-3">
                          <Zap className="h-4 w-4 text-green-400" />
                          <span className="text-sm font-medium text-white">Hot Tier</span>
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="hotRetentionDays" className="text-gray-300 text-xs">Retention (days)</Label>
                          <NumberInput
                            id="hotRetentionDays"
                            min={1}
                            max={3650}
                            fallback={7}
                            value={globalFormData.hotRetentionDays}
                            onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, hotRetentionDays: v }))}
                            className="bg-gray-900 border-gray-600 text-white"
                            data-testid="input-hot-retention"
                          />
                        </div>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Fast access, higher cost</p>
                      </CardContent>
                    </Card>

                    <Card className="bg-gray-800/50 border-gray-700">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-2 mb-3">
                          <HardDrive className="h-4 w-4 text-blue-400" />
                          <span className="text-sm font-medium text-white">Cold Tier</span>
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="coldRetentionDays" className="text-gray-300 text-xs">Retention (days)</Label>
                          <NumberInput
                            id="coldRetentionDays"
                            min={1}
                            max={3650}
                            fallback={90}
                            value={globalFormData.coldRetentionDays}
                            onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, coldRetentionDays: v }))}
                            className="bg-gray-900 border-gray-600 text-white"
                            data-testid="input-cold-retention"
                          />
                        </div>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Medium access, lower cost</p>
                      </CardContent>
                    </Card>

                    <Card className="bg-gray-800/50 border-gray-700">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-2 mb-3">
                          <Archive className="h-4 w-4 text-purple-400" />
                          <span className="text-sm font-medium text-white">Archive</span>
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="archiveRetentionDays" className="text-gray-300 text-xs">Total Retention (days)</Label>
                          <NumberInput
                            id="archiveRetentionDays"
                            min={1}
                            max={3650}
                            fallback={365}
                            value={globalFormData.archiveRetentionDays}
                            onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, archiveRetentionDays: v }))}
                            className="bg-gray-900 border-gray-600 text-white"
                            data-testid="input-archive-retention"
                          />
                        </div>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Slow access, lowest cost</p>
                      </CardContent>
                    </Card>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="format" className="space-y-6">
              <Card className="bg-gray-900/50 border-gray-800">
                <CardHeader className="flex flex-row items-center justify-between">
                  <div>
                    <CardTitle className="text-white flex items-center gap-2">
                      <Settings className="h-5 w-5 text-cyan-400" />
                      Storage Format
                    </CardTitle>
                    <CardDescription>Configure how log data is stored</CardDescription>
                  </div>
                  <Button 
                    onClick={handleSaveGlobal}
                    disabled={saveGlobalMutation.isPending}
                    className="bg-cyan-600 hover:bg-cyan-700"
                    data-testid="button-save-global-format"
                  >
                    <Save className="h-4 w-4 mr-2" />
                    {saveGlobalMutation.isPending ? 'Saving...' : 'Save Settings'}
                  </Button>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label htmlFor="storageFormat" className="text-gray-700 dark:text-gray-300">File Format</Label>
                      <Select
                        value={globalFormData.storageFormat}
                        onValueChange={(value) => setGlobalFormData(prev => ({ ...prev, storageFormat: value }))}
                      >
                        <SelectTrigger className="bg-gray-800 border-gray-700 text-white" data-testid="select-storage-format">
                          <SelectValue placeholder="Select format" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="parquet">Apache Parquet (Recommended)</SelectItem>
                          <SelectItem value="ndjson">NDJSON (Newline-Delimited JSON)</SelectItem>
                          <SelectItem value="orc">Apache ORC</SelectItem>
                          <SelectItem value="avro">Apache Avro</SelectItem>
                        </SelectContent>
                      </Select>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Parquet provides best compression and query performance</p>
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="maxFileSize" className="text-gray-700 dark:text-gray-300">Max File Size (bytes)</Label>
                      <NumberInput
                        id="maxFileSize"
                        min={1048576}
                        fallback={134217728}
                        value={globalFormData.maxFileSize}
                        onValueChange={(v) => setGlobalFormData(prev => ({ ...prev, maxFileSize: v }))}
                        className="bg-gray-800 border-gray-700 text-white"
                        data-testid="input-max-file-size"
                      />
                      <p className="text-xs text-gray-500 dark:text-gray-400">Default: 128 MB ({formatBytes(globalFormData.maxFileSize)})</p>
                    </div>
                  </div>

                  <div className="border-t border-gray-700 pt-4">
                    <Label className="text-gray-300 mb-2 block">Partitioning Strategy</Label>
                    <p className="text-sm text-gray-400 mb-4">
                      Logs are automatically partitioned by date and severity for efficient querying.
                      Example path: <code className="text-cyan-400">/logs/2024/01/15/high/batch_001.parquet</code>
                    </p>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </main>
    </div>
    </RoleGuard>
  );
}
