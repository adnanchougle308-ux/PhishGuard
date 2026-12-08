import ProtectedDataPage from "@/components/ProtectedDataPage";

export default function CampaignsPage() {
  return <ProtectedDataPage title="Campaigns" endpoint="/api/campaigns" />;
}
