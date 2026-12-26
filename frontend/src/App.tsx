import { BrowserRouter, Route, Routes } from 'react-router-dom'

import { AppLayout } from '@/components/AppLayout'
import { AppProviders } from '@/components/AppProviders'
import { CompareScansPage } from '@/pages/CompareScansPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { FindingDetailPage } from '@/pages/FindingDetailPage'
import { FindingsPage } from '@/pages/FindingsPage'
import { NewScanPage } from '@/pages/NewScanPage'
import { RepeaterPage } from '@/pages/RepeaterPage'
import { ReportsPage } from '@/pages/ReportsPage'
import { ScanDetailPage } from '@/pages/ScanDetailPage'
import { ScansPage } from '@/pages/ScansPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { StyleguidePage } from '@/pages/StyleguidePage'
import { TargetDetailPage } from '@/pages/TargetDetailPage'
import { TargetsPage } from '@/pages/TargetsPage'

export function App() {
  return (
    <AppProviders>
      <BrowserRouter>
        <Routes>
          <Route element={<AppLayout />}>
            <Route index element={<DashboardPage />} />
            <Route path="/targets" element={<TargetsPage />} />
            <Route path="/targets/:targetId" element={<TargetDetailPage />} />
            <Route path="/scans" element={<ScansPage />} />
            <Route path="/scans/new" element={<NewScanPage />} />
            <Route path="/scans/compare" element={<CompareScansPage />} />
            <Route path="/scans/:scanId" element={<ScanDetailPage />} />
            <Route path="/findings" element={<FindingsPage />} />
            <Route path="/findings/:findingId" element={<FindingDetailPage />} />
            <Route path="/repeater" element={<RepeaterPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/styleguide" element={<StyleguidePage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AppProviders>
  )
}

export default App
