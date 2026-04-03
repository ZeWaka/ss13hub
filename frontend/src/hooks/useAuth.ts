import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getMe, isLoggedIn, type AuthMeResponse } from "../api/auth";

export function useAuth() {
  const queryClient = useQueryClient();

  const { data: user, isLoading, error } = useQuery<AuthMeResponse>({
    queryKey: ["auth", "me"],
    queryFn: getMe,
    enabled: isLoggedIn(),
    retry: false,
    staleTime: 5 * 60 * 1000,
  });

  const invalidate = () => {
    queryClient.setQueryData(["auth", "me"], null);
    queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
  };

  const isAdmin = user?.roles.some(
    (r) => r === "SysAdmin" || r === "ServerHubAdmin",
  ) ?? false;

  const isSysAdmin = user?.roles.includes("SysAdmin") ?? false;

  return {
    user: user ?? null,
    isLoading: isLoggedIn() && isLoading,
    isLoggedIn: !!user,
    isAdmin,
    isSysAdmin,
    invalidate,
    error,
  };
}
