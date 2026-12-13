// All page routes (react-router). Logged out: landing, login, register. Logged in: every page, inside the shared layout (Navbar).
import { useState, useEffect, useCallback } from "react";
import {
  Routes,
  Route,
  Navigate,
  Outlet,
  useNavigate,
} from "react-router-dom";
import { getToken, clearSession } from "./api";
import Login from "./features/auth/Login";
import Register from "./features/auth/Register";
import Landing from "./features/auth/Landing";
import Navbar from "./components/Navbar";
import DashboardOverview from "./features/dashboard/DashboardOverview";
import TransactionsPage from "./features/transactions/TransactionsPage";
import BudgetPage from "./features/budget/BudgetPage";
import GoalsPage from "./features/goals/GoalsPage";
import AIToolsPage from "./features/ai-tools/AIToolsPage";
import Profile from "./features/profile/Profile";
import EditProfile from "./features/profile/EditProfile";
import TaxAdvisor from "./features/ai-tools/TaxAdvisor";
import InvestmentRecommender from "./features/ai-tools/InvestmentRecommender";
import EducationalLibrary from "./features/ai-tools/EducationalLibrary";
import AICreditCoach from "./features/credit-coach/AICreditCoach";
import PeerForum from "./features/ai-tools/PeerForum";
import WhatIfSimulator from "./features/what-if/WhatIfSimulator";
import AIMistakeLearner from "./features/ai-tools/AIMistakeLearner";
import MembershipPlans from "./features/membership/MembershipPlans";
import MembershipCheckout from "./features/membership/MembershipCheckout";
import { DemoNotice } from "./components/DemoBadge";

import "./styles.css";

/* Navbar + page container shared by every logged-in page.
   Used as a layout route: the matched child route renders in <Outlet />. */
function AppLayout({ userName, onLogout }) {
  return (
    <div className="bg-slate-50 min-h-screen">
      <Navbar userName={userName} onLogout={onLogout} />
      <div className="max-w-6xl mx-auto px-4 py-6">
        <Outlet />
      </div>
    </div>
  );
}

/* Dashboard component - now using DashboardOverview */
function Dashboard({ userId, userName }) {
  return <DashboardOverview userId={userId} userName={userName} />;
}

/* 一些占位组件（保留） */

function CreditCoachPage() {
  return (
    <>
      <h2>AI Credit Coach</h2>
      <p>
        This page will provide personalized credit-building tips, alerts, and
        reminders based on your spending and payment history.
      </p>
    </>
  );
}

function TaxAdvisorPage() {
  return (
    <>
      <h2>State-Wise Tax Advisor</h2>
      <p>
        Here you will be able to view state-specific tax rules and get estimated
        tax refunds based on your profile and location.
      </p>
    </>
  );
}

function InvestmentsPage() {
  return (
    <>
      <h2>Investment Recommender</h2>
      <p>
        This page will suggest safe, student-friendly investment options
        tailored to your goals and risk level.
      </p>
    </>
  );
}

function WhatIfPage() {
  return (
    <>
      <h2>What-If Simulator</h2>
      <p>
        Simulate different scenarios such as saving vs. investing, or paying
        down debt vs. saving cash.
      </p>
    </>
  );
}

function AiMistakesPage() {
  return (
    <>
      <h2>AI Mistake-Learner</h2>
      <p>
        This page will analyze your behavior over time and help you avoid
        repeating costly financial mistakes.
      </p>
    </>
  );
}

function LibraryPage() {
  return (
    <>
      <h2>Educational Library</h2>
      <p>
        Browse beginner-friendly guides on credit, taxes, saving, investing, and
        more.
      </p>
    </>
  );
}

function ForumPage() {
  return (
    <>
      <h2>Peer Forum &amp; Admin Dashboard</h2>
      <p>
        This page will host Q&amp;A threads, peer support, and admin moderation
        tools.
      </p>
    </>
  );
}

function SmartPaymentsPage() {
  return (
    <>
      <h2>Smart Payment Suggestions</h2>
      <DemoNotice variant="work">Placeholder page: this feature has not been built yet.</DemoNotice>
      <p>
        Get recommendations for which card to use and when to pay to optimize
        rewards and credit health.
      </p>
    </>
  );
}

/* Main App component */
export default function App() {
  // A session needs both the userId and the login token. Older sessions saved
  // before tokens were used have only userId, so they are treated as logged out.
  const hasSession = () => Boolean(getToken() && localStorage.getItem("userId"));

  const [userId, setUserId] = useState(() =>
    hasSession() ? localStorage.getItem("userId") : null
  );
  const [userName, setUserName] = useState(() =>
    hasSession() ? localStorage.getItem("userName") : null
  );
  const navigate = useNavigate();

  const handleLogout = useCallback(() => {
    clearSession();
    setUserId(null);
    setUserName(null);
    navigate("/");
  }, [navigate]);

  // api.js fires this when the server answers 401 (token expired or invalid)
  const [sessionExpired, setSessionExpired] = useState(false);
  useEffect(() => {
    const onExpired = () => {
      clearSession();
      setUserId(null);
      setUserName(null);
      setSessionExpired(true);
    };
    window.addEventListener("auth:expired", onExpired);
    return () => window.removeEventListener("auth:expired", onExpired);
  }, []);

  // Redirect only after the logged-out routes are rendered; navigating inside
  // the handler would hit the logged-in "/login" -> "/app" redirect first.
  useEffect(() => {
    if (sessionExpired && !userId) {
      setSessionExpired(false);
      navigate("/login", { replace: true });
    }
  }, [sessionExpired, userId, navigate]);

  /* Logged out: only home, login and register */
  if (!userId) {
    return (
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route
          path="/login"
          element={<Login setUserId={setUserId} setUserName={setUserName} />}
        />
        <Route path="/register" element={<Register />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    );
  }

  /* Logged in: every page shares AppLayout (navbar + container) */
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/app" replace />} />
      <Route path="/login" element={<Navigate to="/app" replace />} />

      <Route element={<AppLayout userName={userName} onLogout={handleLogout} />}>
        <Route path="/app" element={<Dashboard userId={userId} userName={userName} />} />
        <Route path="/goals" element={<GoalsPage userId={userId} />} />
        <Route path="/transactions" element={<TransactionsPage userId={userId} />} />
        <Route path="/budget" element={<BudgetPage userId={userId} />} />
        <Route path="/ai-tools" element={<AIToolsPage />} />
        <Route path="/profile" element={<Profile userId={userId} setUserName={setUserName} />} />
        <Route path="/profile/edit" element={<EditProfile userId={userId} />} />

        {/* Feature pages */}
        <Route path="/credit-coach" element={<AICreditCoach userId={userId} />} />
        <Route path="/tax-advisor" element={<TaxAdvisor userId={userId} />} />
        <Route path="/investments" element={<InvestmentRecommender userId={userId} />} />
        <Route path="/what-if" element={<WhatIfSimulator userId={userId} />} />
        <Route path="/ai-mistakes" element={<AIMistakeLearner />} />
        <Route path="/library" element={<EducationalLibrary />} />
        <Route path="/forum" element={<PeerForum userId={userId} userName={userName} />} />
        <Route path="/smart-payments" element={<SmartPaymentsPage />} />

        {/* Membership */}
        <Route path="/membership" element={<MembershipPlans userId={userId} />} />
        <Route path="/membership/checkout" element={<MembershipCheckout userId={userId} />} />
      </Route>

      <Route path="*" element={<Navigate to="/app" replace />} />
    </Routes>
  );
}
