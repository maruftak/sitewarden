import { Button } from "./Button.tsx";
import { CopyField } from "./CopyField.tsx";
import { PageTitle, Panel } from "./Panel.tsx";
import { Narrow } from "./Shell.tsx";

interface BackupCodesStepProps {
  codes: string[];
  onDone: () => void;
  eyebrow?: string;
}

/** Shows a fresh set of backup codes once. They are never shown again. */
export function BackupCodesStep({
  codes,
  onDone,
  eyebrow = "Two-factor is on",
}: BackupCodesStepProps) {
  return (
    <Narrow>
      <PageTitle eyebrow={eyebrow} title="Save your backup codes">
        If you lose your phone or passkey, each code lets you in once. Keep them somewhere safe,
        like a password manager. We only show them now.
      </PageTitle>
      <Panel className="flex flex-col gap-5">
        <CopyField label="Backup codes" value={codes.join("\n")} secret />
        <p className="text-sm text-ink-soft">Making new codes later replaces all of these.</p>
        <Button onClick={onDone}>I've saved them, continue</Button>
      </Panel>
    </Narrow>
  );
}
