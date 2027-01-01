import '@fontsource/source-sans-pro/300.css';
import '@fontsource/source-sans-pro/400.css';
import '@fontsource/source-sans-pro/600.css';
import '@fontsource/source-sans-pro/700.css';
import 'antd/dist/reset.css';
import '@togoker/lionui-react/styles.css';
import './styles/app.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { RouterProvider } from 'react-router-dom';
import zhCN from 'antd/locale/zh_CN';
import { LionProvider } from '@togoker/lionui-react';
import { router } from './router';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <LionProvider defaultSkin="blue" locale={zhCN}>
      <RouterProvider router={router} />
    </LionProvider>
  </StrictMode>,
);
