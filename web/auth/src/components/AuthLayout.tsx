import { Outlet } from 'react-router-dom';

export function AuthLayout() {
  return (
    <div className="auth-shell">
      <main className="auth-panel">
        <div className="auth-brand" aria-label="LionIAM">
          <span className="auth-logo">LI</span>
          <span className="auth-brand__name">LionIAM</span>
        </div>
        <Outlet />
        <footer className="auth-footer">LionIAM · 统一身份与访问管理</footer>
      </main>
    </div>
  );
}
