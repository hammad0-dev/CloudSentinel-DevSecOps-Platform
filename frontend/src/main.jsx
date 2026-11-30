import React from "react";
import ReactDOM from "react-dom/client";
import { GoogleOAuthProvider } from "@react-oauth/google";
import { Toaster } from "react-hot-toast";
import App from "./App";
import { AuthProvider } from "./context/AuthContext";
import "./styles.css";

const googleClientId = import.meta.env.VITE_GOOGLE_CLIENT_ID;

// Toasts follow the shared palette (styles.css): elevated surface, 1px border, status icon colors.
const toastOptions = {
  style: {
    background: "var(--bg-elevated)",
    color: "var(--text-primary)",
    border: "1px solid var(--border)",
  },
  success: { iconTheme: { primary: "var(--ok)", secondary: "var(--bg-elevated)" } },
  error: { iconTheme: { primary: "var(--bad)", secondary: "var(--bg-elevated)" } },
};

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    {googleClientId ? (
      <GoogleOAuthProvider clientId={googleClientId}>
        <AuthProvider>
          <App />
          <Toaster position="top-right" toastOptions={toastOptions} />
        </AuthProvider>
      </GoogleOAuthProvider>
    ) : (
      <AuthProvider>
        <App />
        <Toaster position="top-right" toastOptions={toastOptions} />
      </AuthProvider>
    )}
  </React.StrictMode>
);
