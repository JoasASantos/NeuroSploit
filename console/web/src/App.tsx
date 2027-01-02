import { ActivityPage } from '@/pages/Activity';
import { useEffect } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes, useNavigate } from 'react-router-dom';
import { setUnauthorizedHandler } from './lib/api';
import { useApp } from './lib/store';
import { useT } from './lib/i18n';
import { Shell } from './components/Shell';
import { Toaster, Spinner } from './components/ui';
import { LoginPage } from './pages/Login';
import { DocsPage } from './pages/Docs';
import { ChatPage } from './pages/Chat';
import { WorkflowsPage } from './pages/Workflows';
import { EditorPage } from './pages/Editor';
import { EngagementsPage } from '@/pages/Engagements';
import { ArsenalPage } from '@/pages/Arsenal';
import { FindingsPage } from '@/pages/Findings';
import { ToolboxPage } from '@/pages/Toolbox';
import { RunsPage, RunDetailPage } from './pages/Runs';
import { ProvidersPage } from './pages/Providers';
import { UsagePage } from './pages/Usage';
import { SkillsPage } from './pages/Skills';
import { SchedulesPage } from '@/pages/Schedules';
import { ScheduleDetailPage } from '@/pages/ScheduleDetail';
import { ProjectPage } from '@/pages/Project';
import { OrganizationPage } from './pages/Organization';
import { JoinPage } from './pages/Join';
import { SettingsPage } from './pages/Settings';
import { McpServersPage } from './pages/McpServers';

function Protected() {
  const { user, booted } = useApp();
  const nav = useNavigate();
  useEffect(() => {
    setUnauthorizedHandler(() => {
      useApp.getState().logout();
      nav('/login');
    });
  }, [nav]);
  if (!booted)
    return (
      <div className="h-full grid place-items-center">
        <Spinner className="size-5 text-acc-400" />
      </div>
    );
  if (!user) return <Navigate to="/login" replace />;
  return (
    <Shell>
      <Outlet />
    </Shell>
  );
}

export function App() {
  const boot = useApp((s) => s.boot);
  useEffect(() => {
    boot();
  }, [boot]);
  /*
   * Re-render the tree when the language changes.
   *
   * `t()` re-renders whatever calls it, but a date or a token count goes through a helper that reads
   * the language without the component knowing, so those would keep the old language until something
   * else happened to re-render them. Subscribing at the root covers every child that is not memoized.
   *
   * Deliberately not `key={language()}`: that would be exact, and it would also remount the tree and
   * drop the event stream of a run in progress. A memoised canvas node keeping last language's
   * thousands separator until its next update is the cheaper of the two wrongs, and navigating
   * anywhere fixes it.
   */
  useT();
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/join" element={<JoinPage />} />
        <Route path="/docs" element={<DocsPage />} />
        <Route path="/docs/:page" element={<DocsPage />} />
        <Route element={<Protected />}>
          <Route path="/" element={<Navigate to="/chat" replace />} />
          <Route path="/chat" element={<ChatPage />} />
          <Route path="/chat/:sessionId" element={<ChatPage />} />
          <Route path="/workflows" element={<WorkflowsPage />} />
          <Route path="/workflows/:id" element={<EditorPage />} />
          <Route path="/engagements" element={<EngagementsPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/arsenal" element={<ArsenalPage />} />
          <Route path="/toolbox" element={<ToolboxPage />} />
          <Route path="/runs" element={<RunsPage />} />
          <Route path="/runs/:id" element={<RunDetailPage />} />
          <Route path="/providers" element={<ProvidersPage />} />
          <Route path="/mcp" element={<McpServersPage />} />
          <Route path="/activity" element={<ActivityPage />} />
          <Route path="/usage" element={<UsagePage />} />
          <Route path="/skills" element={<SkillsPage />} />
          <Route path="/schedules" element={<SchedulesPage />} />
          <Route path="/schedules/:id" element={<ScheduleDetailPage />} />
          <Route path="/projects/:projectId" element={<ProjectPage />} />
          <Route path="/organization" element={<OrganizationPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/chat" replace />} />
        </Route>
      </Routes>
      <Toaster />
    </BrowserRouter>
  );
}
