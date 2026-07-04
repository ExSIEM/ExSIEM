import { useState, lazy, Suspense } from "react";
import type { ReactNode } from "react";
import type { UploadResult } from "@uppy/core";
import { Button } from "@/components/ui/button";

// The Uppy machinery lives in a separate module so it is code-split into its
// own async chunk. It is only imported the first time the user opens the
// uploader, keeping Uppy off the initial page chunk (e.g. the assets page).
const UppyDashboard = lazy(() => import("./UppyDashboard"));

interface ObjectUploaderProps {
  maxNumberOfFiles?: number;
  maxFileSize?: number;
  onGetUploadParameters: () => Promise<{
    method: "PUT";
    url: string;
  }>;
  onComplete?: (
    result: UploadResult<Record<string, unknown>, Record<string, unknown>>
  ) => void;
  buttonClassName?: string;
  children: ReactNode;
  allowedFileTypes?: string[];
}

/**
 * A file upload component that renders as a button and provides a modal interface for
 * file management.
 *
 * Features:
 * - Renders as a customizable button that opens a file upload modal
 * - Provides a modal interface for:
 *   - File selection
 *   - File preview
 *   - Upload progress tracking
 *   - Upload status display
 *
 * The component uses Uppy under the hood to handle all file upload functionality.
 * Uppy is lazily loaded on first open so it does not weigh down the initial page
 * bundle. All file management features are handled by the Uppy dashboard modal.
 *
 * @param props - Component props
 * @param props.maxNumberOfFiles - Maximum number of files allowed to be uploaded
 *   (default: 1)
 * @param props.maxFileSize - Maximum file size in bytes (default: 10MB)
 * @param props.onGetUploadParameters - Function to get upload parameters (method and URL).
 *   Typically used to fetch a presigned URL from the backend server for direct-to-S3
 *   uploads.
 * @param props.onComplete - Callback function called when upload is complete. Typically
 *   used to make post-upload API calls to update server state and set object ACL
 *   policies.
 * @param props.buttonClassName - Optional CSS class name for the button
 * @param props.children - Content to be rendered inside the button
 * @param props.allowedFileTypes - Array of allowed MIME types (default: CSV files only)
 */
export function ObjectUploader({
  maxNumberOfFiles = 1,
  maxFileSize = 10485760, // 10MB default
  onGetUploadParameters,
  onComplete,
  buttonClassName,
  children,
  allowedFileTypes = ["text/csv"],
}: ObjectUploaderProps) {
  const [showModal, setShowModal] = useState(false);
  // Once opened the modal stays mounted so the Uppy instance (and its in-flight
  // upload state) survives close/reopen; it is never mounted until first click.
  const [everOpened, setEverOpened] = useState(false);

  return (
    <div>
      <Button
        onClick={() => {
          setEverOpened(true);
          setShowModal(true);
        }}
        className={buttonClassName}
        data-testid="upload-csv-button"
      >
        {children}
      </Button>

      {everOpened && (
        <Suspense fallback={null}>
          <UppyDashboard
            open={showModal}
            onRequestClose={() => setShowModal(false)}
            maxNumberOfFiles={maxNumberOfFiles}
            maxFileSize={maxFileSize}
            allowedFileTypes={allowedFileTypes}
            onGetUploadParameters={onGetUploadParameters}
            onComplete={onComplete}
          />
        </Suspense>
      )}
    </div>
  );
}
