import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider } from "./auth/AuthContext";
import Login from "./pages/Login";
import LoginOrg from "./pages/LoginOrg";
import SetPassword from "./pages/SetPassword";
import AdminLogin from "./pages/admin/AdminLogin";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/components.css";

// Everything someone without a session gets to load. Keep it small: what it
// imports is public, and its file name changes with it.
const queryClient = new QueryClient();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/login/:slug" element={<AuthProvider><LoginOrg /></AuthProvider>} />
          <Route path="/set-password" element={<SetPassword />} />
          <Route path="/admin/login" element={<AdminLogin />} />
          <Route path="/admin/set-password" element={<SetPassword realm="/admin" />} />
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>,
);
