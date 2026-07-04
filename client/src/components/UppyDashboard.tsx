import { useState } from "react";
import Uppy from "@uppy/core";
import { DashboardModal } from "@uppy/react";
import "@uppy/core/dist/style.min.css";
import "@uppy/dashboard/dist/style.min.css";
import AwsS3 from "@uppy/aws-s3";
import type { UploadResult } from "@uppy/core";

export interface UppyDashboardProps {
  open: boolean;
  onRequestClose: () => void;
  maxNumberOfFiles: number;
  maxFileSize: number;
  allowedFileTypes: string[];
  onGetUploadParameters: () => Promise<{ method: "PUT"; url: string }>;
  onComplete?: (
    result: UploadResult<Record<string, unknown>, Record<string, unknown>>
  ) => void;
}

/**
 * The Uppy-backed upload modal, split into its own module so the heavy Uppy
 * bundle (core + react + aws-s3 + dashboard CSS, ~180 kB) is code-split into a
 * separate async chunk and only fetched when the user actually opens an
 * uploader — not on every page that renders an `<ObjectUploader>` button.
 */
export default function UppyDashboard({
  open,
  onRequestClose,
  maxNumberOfFiles,
  maxFileSize,
  allowedFileTypes,
  onGetUploadParameters,
  onComplete,
}: UppyDashboardProps) {
  const [uppy] = useState(() =>
    new Uppy({
      restrictions: { maxNumberOfFiles, maxFileSize, allowedFileTypes },
      autoProceed: false,
    })
      .use(AwsS3, {
        shouldUseMultipart: false,
        getUploadParameters: onGetUploadParameters,
      })
      .on("complete", (result) => {
        onComplete?.(result);
        onRequestClose();
      })
  );

  return (
    <DashboardModal
      uppy={uppy}
      open={open}
      onRequestClose={onRequestClose}
      proudlyDisplayPoweredByUppy={false}
    />
  );
}
