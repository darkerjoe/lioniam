/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_IAM_ADMIN_CLIENT_ID?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
