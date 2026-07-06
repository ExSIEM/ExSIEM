// Minimal ambient declaration for adm-zip (no @types package installed).
// Covers only the surface maxmindService.ts uses: reading a buffer, listing
// entries, and pulling each entry's name + data.
declare module "adm-zip" {
  interface IZipEntry {
    entryName: string;
    header: { size: number; compressedSize: number };
    getData(): Buffer;
  }
  class AdmZip {
    constructor(input?: Buffer | string);
    getEntries(): IZipEntry[];
    getEntry(name: string): IZipEntry | null;
    readAsText(entry: IZipEntry | string): string;
  }
  export = AdmZip;
}
