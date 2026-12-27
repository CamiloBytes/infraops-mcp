import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { PrimeReactProvider } from "primereact/api";
import { MotionConfig } from "motion/react";
import { App } from "./App";
import { FeedbackProvider } from "./providers/FeedbackProvider";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <PrimeReactProvider value={{ unstyled: true }}>
      <MotionConfig reducedMotion="user">
        <FeedbackProvider>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </FeedbackProvider>
      </MotionConfig>
    </PrimeReactProvider>
  </React.StrictMode>,
);
