import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createRouter,
  createRootRoute,
  createRoute,
  RouterProvider,
  Outlet,
  Link,
  redirect,
  useMatches,
  useNavigate,
} from "@tanstack/react-router";
import { Tabs, Button } from "tgui-core/components";
import "./index.scss";
import { useAuth } from "./hooks/useAuth";
import { isLoggedIn, logout } from "./api/auth";
import { LoginPage } from "./pages/login";
import { RegisterPage } from "./pages/register";
import { ServersPage } from "./pages/servers";
import { AccountPage } from "./pages/account";
import { AdminUsersPage } from "./pages/admin/users";
import { AdminAuditLogsPage } from "./pages/admin/audit-logs";
import { AdminServersPage } from "./pages/admin/servers";
import { AdminUserDetailPage } from "./pages/admin/user-detail";
import { ConfirmEmailPage } from "./pages/confirm-email";
import { ResetPasswordPage } from "./pages/reset-password";
import { ForgotPasswordPage } from "./pages/forgot-password";
import { OAuthCallbackPage } from "./pages/oauth-callback";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
    },
  },
});

// -- Layout --

function AppShell() {
  const { user, isAdmin, invalidate } = useAuth();
  const navigate = useNavigate();
  const matches = useMatches();
  const currentPath = matches[matches.length - 1]?.pathname ?? "/servers";
  const isAuthPage = currentPath === "/login" || currentPath === "/register"
    || currentPath === "/confirm-email" || currentPath === "/reset-password"
    || currentPath === "/forgot-password" || currentPath === "/oauth/callback";

  const handleLogout = async () => {
    await logout();
    invalidate();
    navigate({ to: "/servers" });
  };

  return (
    <div className="Window">
      <div className="Window__header">
        <div className="Window__titlebar">
          <Link to="/servers" className="Window__titlebar__title">
            <img src="/ss13.png" alt="" className="Window__titlebar__icon" />
            SS13 Hub
          </Link>
        </div>
        {!isAuthPage && user && (
        <Tabs>
          <Link to="/servers" style={{ textDecoration: "none" }}>
            <Tabs.Tab selected={currentPath === "/servers"}>
              Servers
            </Tabs.Tab>
          </Link>
          {user && (
            <Link to="/account" style={{ textDecoration: "none" }}>
              <Tabs.Tab selected={currentPath === "/account"}>
                Account
              </Tabs.Tab>
            </Link>
          )}
          {isAdmin && (
            <>
              <Link to="/admin/users" style={{ textDecoration: "none" }}>
                <Tabs.Tab selected={currentPath.startsWith("/admin/users")}>
                  Users
                </Tabs.Tab>
              </Link>
              <Link to="/admin/audit-logs" style={{ textDecoration: "none" }}>
                <Tabs.Tab selected={currentPath === "/admin/audit-logs"}>
                  Audit Logs
                </Tabs.Tab>
              </Link>
              <Link to="/admin/servers" style={{ textDecoration: "none" }}>
                <Tabs.Tab selected={currentPath === "/admin/servers"}>
                  Admin Servers
                </Tabs.Tab>
              </Link>
            </>
          )}
        </Tabs>
        )}
      </div>
      <div className="Window__content">
        <Outlet />
      </div>
      <div className="Window__footer">
        {user ? (
          <>
            <div className="Window__footer__user">
              <div className="Window__footer__avatar">
                {user.username.charAt(0).toUpperCase()}
              </div>
              <div className="Window__footer__info">
                <span className="Window__footer__username">{user.username}</span>
                <span className="Window__footer__email">{user.email}</span>
              </div>
              <Button onClick={handleLogout}>Logout</Button>
            </div>
          </>
        ) : (
          <div className="Window__footer__user">
            <Link to="/login" style={{ textDecoration: "none" }}>
              <Button>Login</Button>
            </Link>
            <Link to="/register" style={{ textDecoration: "none" }}>
              <Button>Register</Button>
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}

// -- Routes --

const rootRoute = createRootRoute({
  component: AppShell,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: "/servers" });
  },
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
});

const registerRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/register",
  component: RegisterPage,
});

const serversRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/servers",
  component: ServersPage,
});

const accountRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/account",
  component: AccountPage,
  beforeLoad: () => {
    if (!isLoggedIn()) {
      throw redirect({ to: "/login" });
    }
  },
});

const adminUsersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/admin/users",
  component: AdminUsersPage,
  beforeLoad: () => {
    if (!isLoggedIn()) {
      throw redirect({ to: "/login" });
    }
  },
});

const adminUserDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/admin/users/$userId",
  component: ({}: any) => {
    const { userId } = adminUserDetailRoute.useParams();
    return <AdminUserDetailPage userId={userId} />;
  },
  beforeLoad: () => {
    if (!isLoggedIn()) {
      throw redirect({ to: "/login" });
    }
  },
});

const adminAuditLogsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/admin/audit-logs",
  component: AdminAuditLogsPage,
  beforeLoad: () => {
    if (!isLoggedIn()) {
      throw redirect({ to: "/login" });
    }
  },
});

const adminServersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/admin/servers",
  component: AdminServersPage,
  beforeLoad: () => {
    if (!isLoggedIn()) {
      throw redirect({ to: "/login" });
    }
  },
});

const forgotPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/forgot-password",
  component: ForgotPasswordPage,
});

const confirmEmailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/confirm-email",
  validateSearch: (search: Record<string, unknown>) => ({
    token: (search.token as string) ?? "",
  }),
  component: () => {
    const { token } = confirmEmailRoute.useSearch();
    return <ConfirmEmailPage token={token} />;
  },
});

const oauthCallbackRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/oauth/callback",
  validateSearch: (search: Record<string, unknown>) => ({
    code: (search.code as string) ?? undefined,
    linked: (search.linked as string) ?? undefined,
    error: (search.error as string) ?? undefined,
  }),
  component: () => {
    const { code, linked, error } = oauthCallbackRoute.useSearch();
    return <OAuthCallbackPage code={code} linked={linked} error={error} />;
  },
});

const resetPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/reset-password",
  validateSearch: (search: Record<string, unknown>) => ({
    token: (search.token as string) ?? "",
  }),
  component: () => {
    const { token } = resetPasswordRoute.useSearch();
    return <ResetPasswordPage token={token} />;
  },
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  loginRoute,
  registerRoute,
  serversRoute,
  accountRoute,
  forgotPasswordRoute,
  confirmEmailRoute,
  resetPasswordRoute,
  oauthCallbackRoute,
  adminUsersRoute,
  adminUserDetailRoute,
  adminAuditLogsRoute,
  adminServersRoute,
]);

const router = createRouter({ routeTree });

// -- App --

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
