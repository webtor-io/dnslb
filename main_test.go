package main

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func pod(phase corev1.PodPhase, ready corev1.ConditionStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{Phase: phase, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}}}
}

func TestPodReady(t *testing.T) {
	// worker64, 2026-12-02: node unreachable, pod stays Running with Ready=False.
	if podReady(pod(corev1.PodRunning, corev1.ConditionFalse)) {
		t.Fatal("pod on a dead node counted as ready")
	}
	if !podReady(pod(corev1.PodRunning, corev1.ConditionTrue)) {
		t.Fatal("healthy pod not counted")
	}
}
