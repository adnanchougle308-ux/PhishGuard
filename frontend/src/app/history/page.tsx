import ProtectedDataPage from "@/components/ProtectedDataPage";

export default function HistoryPage() {
  return <ProtectedDataPage title="Your analysis history" endpoint="/api/history" />;
}
