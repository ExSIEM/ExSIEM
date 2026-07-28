import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { getQueryFn, syncAuthIdentity } from "@/lib/queryClient";

export function useAuth() {
  const { data: user, isLoading, isError } = useQuery({
    queryKey: ["/api/auth/user"],
    queryFn: getQueryFn({ on401: "returnNull" }),
    retry: false,
  });

  // Every cache key is the request URL alone, and the QueryClient is a module
  // singleton that outlives a sign-out, so the cache MUST be dropped whenever the
  // authenticated identity changes — including on the transition to signed-out,
  // which happens the moment a session expires and is the earliest safe point.
  // Idempotent: only an actual identity change clears anything.
  useEffect(() => {
    if (!isLoading) syncAuthIdentity(user ?? null);
  }, [user, isLoading]);

  return {
    user,
    isLoading,
    isError,
    isAuthenticated: !!user && !isError,
  };
}