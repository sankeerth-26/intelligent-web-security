"""Stage 2E offline security pipeline integration.

Connects Stage 2B reconnaissance execution to Stage 2D vulnerability service
analysis in a typed, deterministic, and strictly offline orchestration flow.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceRequest,
    ReconnaissanceResult,
)
from app.reconnaissance.executor import ReconnaissanceExecutor
from app.vulnerability_detection import VulnerabilityDetector, VulnerabilityFinding
from app.vulnerability_service import (
    ServiceOutcome,
    VulnerabilityServiceResult,
    analyse,
)


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """End-to-end result of a security pipeline run.

    Preserves both the underlying Stage 2B ReconnaissanceResult (when available)
    and the Stage 2D VulnerabilityServiceResult.
    """

    reconnaissance: ReconnaissanceResult | None
    analysis: VulnerabilityServiceResult

    @property
    def outcome(self) -> ServiceOutcome:
        return self.analysis.outcome

    @property
    def findings(self) -> tuple[VulnerabilityFinding, ...]:
        return self.analysis.findings

    @property
    def error_code(self) -> str | None:
        return self.analysis.error_code


class SecurityPipeline:
    """Offline security pipeline orchestrating Stage 2B and Stage 2D."""

    def __init__(
        self,
        executor: ReconnaissanceExecutor,
        *,
        detector: VulnerabilityDetector | None = None,
    ) -> None:
        self._executor = executor
        self._detector = detector

    @property
    def executor(self) -> ReconnaissanceExecutor:
        return self._executor

    @property
    def detector(self) -> VulnerabilityDetector | None:
        return self._detector

    async def run(
        self,
        request: ReconnaissanceRequest,
        *,
        target_path: str | None = None,
    ) -> PipelineResult:
        """Run reconnaissance and subsequent vulnerability analysis on a single request."""
        if not isinstance(request, ReconnaissanceRequest):
            return PipelineResult(
                reconnaissance=None,
                analysis=VulnerabilityServiceResult(
                    outcome=ServiceOutcome.INVALID_INPUT,
                    error_code="invalid_input",
                ),
            )

        effective_path = (
            target_path
            if target_path is not None
            else (getattr(getattr(request, "target", None), "path", None) or "/")
        )

        try:
            recon_result = await self._executor.run(request)
        except Exception:
            return PipelineResult(
                reconnaissance=None,
                analysis=VulnerabilityServiceResult(
                    outcome=ServiceOutcome.EXECUTION_FAILED,
                    error_code=ReconErrorCode.INTERNAL_ERROR.value,
                ),
            )

        try:
            analysis_result = analyse(
                recon_result,
                detector=self._detector,
                target_path=effective_path,
            )
        except Exception:
            analysis_result = VulnerabilityServiceResult(
                outcome=ServiceOutcome.EXECUTION_FAILED,
                error_code=ReconErrorCode.INTERNAL_ERROR.value,
            )

        return PipelineResult(
            reconnaissance=recon_result,
            analysis=analysis_result,
        )

    async def run_batch(
        self,
        requests: Sequence[ReconnaissanceRequest],
        *,
        target_path: str | None = None,
    ) -> tuple[PipelineResult, ...]:
        """Run pipeline for a sequence of requests preserving order and isolating failures."""
        if not isinstance(requests, Sequence):
            return ()

        outcomes: list[PipelineResult] = []
        for req in requests:
            try:
                res = await self.run(req, target_path=target_path)
                outcomes.append(res)
            except Exception:
                outcomes.append(
                    PipelineResult(
                        reconnaissance=None,
                        analysis=VulnerabilityServiceResult(
                            outcome=ServiceOutcome.EXECUTION_FAILED,
                            error_code=ReconErrorCode.INTERNAL_ERROR.value,
                        ),
                    )
                )
        return tuple(outcomes)


async def run_pipeline(
    executor: ReconnaissanceExecutor,
    request: ReconnaissanceRequest,
    *,
    detector: VulnerabilityDetector | None = None,
    target_path: str | None = None,
) -> PipelineResult:
    """Convenience helper to run a single pipeline execution."""
    pipeline = SecurityPipeline(executor, detector=detector)
    return await pipeline.run(request, target_path=target_path)


async def run_pipeline_batch(
    executor: ReconnaissanceExecutor,
    requests: Sequence[ReconnaissanceRequest],
    *,
    detector: VulnerabilityDetector | None = None,
    target_path: str | None = None,
) -> tuple[PipelineResult, ...]:
    """Convenience helper to run a batch pipeline execution."""
    pipeline = SecurityPipeline(executor, detector=detector)
    return await pipeline.run_batch(requests, target_path=target_path)
