import { TabsClient } from "./tabs-client";

export const dynamic = "force-dynamic";

export default function TabsPage() {
  return (
    <>
      <h1>Tabs</h1>
      <TabsClient />
    </>
  );
}
