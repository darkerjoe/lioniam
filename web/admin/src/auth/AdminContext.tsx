import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { errorMessage } from '../api/client';
import { getAdminMe } from '../api/admin';
import type { AdminMe, TenantAccess } from '../api/types';

type AdminContextValue = {
  me: AdminMe | null;
  loading: boolean;
  error: string;
  refresh: () => Promise<void>;
  selectedTenantId: string;
  setSelectedTenantId: (tenantId: string) => void;
  selectedTenant: TenantAccess | undefined;
  hasPermission: (permission: string) => boolean;
};

const AdminContext = createContext<AdminContextValue | null>(null);

export function AdminProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<AdminMe | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedTenantId, setSelectedTenantIdState] = useState('');

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const result = await getAdminMe();
      setMe(result);
      setSelectedTenantIdState((current) => (
        result.tenants.some((tenant) => tenant.tenant_id === current)
          ? current
          : result.tenants[0]?.tenant_id ?? ''
      ));
    } catch (cause) {
      setError(errorMessage(cause));
      setMe(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const value = useMemo<AdminContextValue>(() => ({
    me,
    loading,
    error,
    refresh,
    selectedTenantId,
    setSelectedTenantId: setSelectedTenantIdState,
    selectedTenant: me?.tenants.find((tenant) => tenant.tenant_id === selectedTenantId),
    hasPermission: (permission) => Boolean(me?.tenants.some((tenant) => tenant.permissions.includes(permission))),
  }), [error, loading, me, refresh, selectedTenantId]);

  return <AdminContext.Provider value={value}>{children}</AdminContext.Provider>;
}

export function useAdmin() {
  const value = useContext(AdminContext);
  if (!value) {
    throw new Error('useAdmin must be used inside AdminProvider');
  }
  return value;
}
