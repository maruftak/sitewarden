import { act, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { useMode } from "./prefs.ts";

function Reader({ id }: { id: string }) {
  const [mode] = useMode();
  return <span data-testid={id}>{mode}</span>;
}

function Toggle() {
  const [, setMode] = useMode();
  return (
    <button type="button" onClick={() => setMode("expert")}>
      expert
    </button>
  );
}

test("a mode change reaches every component at once", () => {
  render(
    <>
      <Toggle />
      <Reader id="a" />
      <Reader id="b" />
    </>,
  );
  expect(screen.getByTestId("a").textContent).toBe("simple");
  act(() => screen.getByRole("button").click());
  expect(screen.getByTestId("a").textContent).toBe("expert");
  expect(screen.getByTestId("b").textContent).toBe("expert");
  expect(window.localStorage.getItem("soc.mode")).toBe("expert");
});
