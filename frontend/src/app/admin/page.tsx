import ProtectedDataPage from "@/components/ProtectedDataPage";

export default function AdminPage() {
  return <ProtectedDataPage title="Admin dashboard" endpoint="/api/admin/overview" />;
}
